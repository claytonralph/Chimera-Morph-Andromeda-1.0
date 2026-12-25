// SPDX-License-Identifier: Apache-2.0

package tlsbridge

//lint:file-ignore SA1012 these tests pass nil contexts on purpose to prove they are rejected

import (
	"encoding/pem"
	"testing"
)

func TestExplicitTrustBundleRejectsPartialTrust(t *testing.T) {
	f := credentials(t)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.caDER})
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate[0]})
	invalid := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid")})
	if pool, err := parseExplicitTrustBundle(ca); err != nil || pool == nil {
		t.Fatal("valid CA rejected", err)
	}
	for _, raw := range [][]byte{
		nil, leaf, append(append([]byte(nil), ca...), invalid...),
		append(append([]byte(nil), invalid...), ca...),
		append(append([]byte(nil), ca...), leaf...),
		append(append([]byte(nil), ca...), ca...),
		append(append([]byte(nil), ca...), []byte("unexpected trailing data")...),
		append([]byte("unexpected leading data\n"), ca...),
		append([]byte("-----BEGIN CERTIFICATE-----\ninvalid!\n"), ca...),
	} {
		if pool, err := parseExplicitTrustBundle(raw); err == nil || pool != nil {
			t.Fatal("invalid or partial trust accepted")
		}
	}
}

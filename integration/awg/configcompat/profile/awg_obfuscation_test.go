// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"strings"
	"testing"
)

func TestObfuscationReachesTheBackend(t *testing.T) {
	a, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	text := "[Interface]\nPrivateKey = " + a.PrivateKey + "\nAddress = 10.203.71.2/24\nMTU = 1420\n" +
		"Jc = 4\nJmin = 50\nJmax = 600\nS1 = 77\nS2 = 30\nS3 = 41\n" +
		"H1 = 100000-199999\nH2 = 300000-399999\nH3 = 500000-599999\nH4 = 700000-4294967295\n" +
		"[Peer]\nPublicKey = " + b.PublicKey + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 10.203.71.1/32\n"
	cfg, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"jc=4", "jmin=50", "jmax=600", "s1=77", "s2=30", "s3=41", "h1=100000-199999", "h2=300000-399999", "h3=500000-599999", "h4=700000-4294967295"} {
		if !strings.Contains(cfg.UAPI, line+"\n") {
			t.Fatalf("backend command lacks %s", line)
		}
	}
	if cfg.Model().BackendExtensions {
		t.Fatal("obfuscation counted as a backend extension")
	}
}

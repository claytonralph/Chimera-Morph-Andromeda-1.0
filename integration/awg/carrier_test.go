// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"strings"
	"testing"
)

func TestManagedCarrierConfig(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.203.71.2/24\nListenPort = 51821\n"
	peer := "\n[Peer]\nPublicKey = " + testKey(65) + "\nEndpoint = 127.0.0.1:51822\nAllowedIPs = 10.203.71.1/32\n"
	quic := "ChimeraCarrier = quic\nCarrierRole = client\nCarrierListen = 127.0.0.1:51822\nCarrierRemote = 192.0.2.1:443\nCarrierCA = ca.pem\nCarrierCert = client.pem\nCarrierKey = client.key\nCarrierServerName = vpn.example\n"
	for _, tc := range []struct {
		name, options, peer string
		good                bool
	}{
		{"direct", "", peer, true},
		{"quic", quic, peer, true},
		{"http3", strings.Replace(quic, "= quic", "= http3", 1) + "CarrierTarget = 127.0.0.1:51820\n", peer, true},
		{"missing credentials", strings.Replace(quic, "CarrierKey = client.key\n", "", 1), peer, false},
		{"direct endpoint", quic, strings.Replace(peer, "127.0.0.1:51822", "192.0.2.1:51820", 1), false},
		{"recursive remote", strings.Replace(quic, "192.0.2.1:443", "10.203.71.1:443", 1), peer, false},
		{"oversize", quic + "MTU = 5000\n", peer, false},
		{"orphan options", "CarrierRemote = 192.0.2.1:443\n", peer, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseConfig(base + tc.options + tc.peer)
			if (err == nil) != tc.good {
				t.Fatalf("unexpected result: %v", err)
			}
			if err == nil && strings.Contains(cfg.UAPI, "carrier") {
				t.Fatal("carrier config leaked into backend UAPI")
			}
		})
	}
}

func TestAllRuntimePreset(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.203.71.2/24\nChimeraAllRuntime = true\n"
	peer := "[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.203.71.1/32\n"
	cfg, err := ParseConfig(base + peer)
	if err != nil {
		t.Fatal(err)
	}
	i := cfg.Interface
	if !i.ChimeraMorph || !i.ChimeraGenome || !i.ChimeraEvolution || !i.ChimeraObserver || !i.ChimeraSurvival || !i.ChimeraMemory || !i.ChimeraMobility || !i.ChimeraTransportControl || !i.ChimeraSafety || !i.ChimeraTiming {
		t.Fatal("preset omitted a runtime feature")
	}
	if i.TimingJitterUS != 100 || i.TimingGapUS != 250 {
		t.Fatal("wrong preset timing defaults")
	}
	for _, extra := range []string{"ChimeraMorph = false\n", "ChimeraTiming = false\n", "ChimeraMaxPadding = 0\n", "ChimeraHourlyBudget = 0\n"} {
		if _, err := ParseConfig(base + extra + peer); err == nil {
			t.Fatalf("accepted conflicting preset: %s", extra)
		}
	}
}

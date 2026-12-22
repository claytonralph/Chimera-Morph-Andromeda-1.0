// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

// Exercise the existing ordinary UDP adapter on loopback with memory TUNs.
// This validates local observations, not active endpoint selection or WAN delivery.
func TestLocalCoreObservationsOnEncryptedDirectTraffic(t *testing.T) {
	for _, mode := range []string{"disabled", "explicit", "application-default"} {
		enabled := mode != "disabled"
		t.Run(mode, func(t *testing.T) {
			a, b := contractKeys(t)
			port := labUDPPort(t)
			other := labUDPPort(t)
			for other == port {
				other = labUDPPort(t)
			}
			options := "ChimeraAllRuntime = false\n"
			if mode == "application-default" {
				// Observers only; the plain everything-on default is covered elsewhere.
				options = "ChimeraObserver = true\nChimeraSurvival = true\nChimeraMemory = true\nChimeraMobility = true\n"
			}
			if mode == "explicit" {
				options = "ChimeraObserver = true\nChimeraSurvival = true\nChimeraMemory = true\nChimeraMobility = true\n"
			}
			config := func(k, peer KeyPair, src, dst, p int, endpoint string) Config {
				raw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.%d/24\nListenPort = %d\nMTU = 1420\n%s[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.%d/32\n", k.PrivateKey, src, p, options, peer.PublicKey, dst)
				if endpoint != "" {
					raw += "Endpoint = " + endpoint + "\n"
				}
				parse := ParseConfig
				if mode == "application-default" {
					parse = ValidateApplicationProfile
				}
				c, err := parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			st, sw, _ := labDevice(t, config(a, b, 1, 2, port, ""))
			ct, cw, _ := labDevice(t, config(b, a, 2, 1, other, labAddr(port)))
			transfer := func(from, to *loopbackPacketDevice, p []byte) {
				t.Helper()
				select {
				case from.outbound <- p:
				case <-time.After(5 * time.Second):
					t.Fatal("submit timeout")
				}
				select {
				case got := <-to.inbound:
					if !bytes.Equal(got, p) {
						t.Fatal("payload mismatch")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("delivery timeout")
				}
			}
			for i := 0; i < 8; i++ {
				p := labPacket(2, 1, 84)
				p[28] = byte(i)
				transfer(ct, st, p)
				p = labPacket(1, 2, 84)
				p[28] = byte(i)
				transfer(st, ct, p)
			}
			// Asynchronous observations can finish after the peer receives a packet.
			deadline := time.Now().Add(time.Second)
			for _, w := range []*coreTun{sw, cw} {
				for {
					e := w.runtimeEvidence()
					if w.inboundPackets.Load() == 8 && w.outboundPackets.Load() == 8 && (!enabled || (e.SurvivalEvents > 0 && e.MemorySamples > 0 && e.MobilityObservedPeers == 1)) {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("missing local evidence: %+v", e)
					}
					time.Sleep(time.Millisecond)
				}
				e := w.runtimeEvidence()
				if e.GenomeDecisions != 0 || w.testMorphPaddingDecisions() != 0 || e.TimingBatches != 0 {
					t.Fatal("observations enabled packet shaping")
				}
				if e.MobilityObservationEnabled != enabled || e.BioCoreObservationEnabled != enabled {
					t.Fatal("incorrect observation availability")
				}
				if !enabled && (e.SurvivalEvents != 0 || e.MemorySamples != 0 || e.MobilityObservedPeers != 0) {
					t.Fatal("disabled observer produced evidence")
				}
				if e.MobilityEndpointChanges != 0 {
					t.Fatal("stable loopback endpoint recorded as changed")
				}
			}
		})
	}
}

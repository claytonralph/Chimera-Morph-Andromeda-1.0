// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"bytes"
	c "chimera.dev/contracts"
	"context"
	"fmt"
	"testing"
	"time"
)

// Exercise the already-reviewed AWG pre-seal hook and independent Core
// Genome budget using actual encrypted UDP, without changing its wire format.
// This does not claim independent outer padding on other backends.
func TestIndependentGenomeActualAWGBudget(t *testing.T) {
	a, b := contractKeys(t)
	port := labUDPPort(t)
	other := labUDPPort(t)
	for other == port {
		other = labUDPPort(t)
	}
	// The default one-minute token bucket for 128 bytes/hour is only
	// two bytes, which rejects larger optional padding requests and cannot
	// reliably exercise positive padding. Give this deliberate
	// hard-hourly-ceiling test a full 128-byte burst, keeping both
	// the enabled token bucket and the original hard ceiling.
	const budget = 128
	cfg := func(k, peer KeyPair, src, dst, p int, endpoint string) Config {
		raw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.%d/24\nListenPort = %d\nMTU = 1420\nChimeraMorph = true\nChimeraGenome = true\nChimeraMaxPadding = 64\nChimeraHourlyBudget = %d\nChimeraTokenCapacity = %d\nChimeraTokenRate = 1\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.%d/32\n", k.PrivateKey, src, p, budget, budget, peer.PublicKey, dst)
		if endpoint != "" {
			raw += "Endpoint = " + endpoint + "\n"
		}
		c, e := ParseConfig(raw)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	server, st := contractLab(t, cfg(a, b, 1, 2, port, ""))
	client, ct := contractLab(t, cfg(b, a, 2, 1, other, labAddr(port)))
	for _, backend := range []*ContractBackend{server, client} {
		if err := backend.Start(context.Background(), 1, c.CapabilityNativeMorph|c.CapabilityNativeGenome); err != nil {
			t.Fatal(err)
		}
	}
	sw, cw := server.manager.core, client.manager.core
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
				t.Fatal("authenticated payload changed")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("delivery timeout")
		}
	}
	for i := 0; i < 64; i++ {
		p := labPacket(2, 1, 84)
		p[28] = byte(i)
		transfer(*ct, *st, p)
		p = labPacket(1, 2, 84)
		p[28] = byte(i)
		transfer(*st, *ct, p)
	}
	for _, w := range []*coreTun{sw, cw} {
		e := w.runtimeEvidence()
		used := e.GenomeBudgetBytes
		if e.GenomeReadyPeers != 1 || e.GenomeDecisions < 64 || used == 0 || used > budget || w.testMorphPaddingBytes() != used {
			t.Fatalf("invalid Genome evidence: %+v padded=%d", e, w.testMorphPaddingBytes())
		}
		t.Logf("Genome decisions=%d, reserved padding=%d/%d bytes, actual payload delivery preserved", e.GenomeDecisions, used, budget)
	}
	// Budget exhaustion or a lowered ceiling may deny optional padding but must
	// never stop the real tunnel. Do not reset the existing per-peer accounting.
	sw.config.GenomeHourlyBudget.Store(1)
	cw.config.GenomeHourlyBudget.Store(1)
	beforeS, beforeC := sw.runtimeEvidence().GenomeBudgetBytes, cw.runtimeEvidence().GenomeBudgetBytes
	for i := 0; i < 8; i++ {
		transfer(*ct, *st, labPacket(2, 1, 84))
		transfer(*st, *ct, labPacket(1, 2, 84))
	}
	if sw.runtimeEvidence().GenomeBudgetBytes != beforeS || cw.runtimeEvidence().GenomeBudgetBytes != beforeC {
		t.Fatal("lowered budget replenished existing reservations")
	}
}

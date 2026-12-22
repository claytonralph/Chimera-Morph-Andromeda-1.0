// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

// Actual encrypted backend and real UDP sockets, but an in-memory packet device.
// The server's IP is outside the client's tunnel subnet. This proves the default
// peer selector carries real packets rather than merely parsing successfully.
func TestFullTunnelEncryptedDefaultPeer(t *testing.T) {
	a, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	b, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	sp, cp := labUDPPort(t), labUDPPort(t)
	for cp == sp {
		cp = labUDPPort(t)
	}
	sc, e := ParseConfig(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.1/24\nListenPort = %d\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.2/32\n", a.PrivateKey, sp, b.PublicKey))
	if e != nil {
		t.Fatal(e)
	}
	cc, e := parseConfig(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/24\nListenPort = %d\nTable = off\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\n", b.PrivateKey, cp, a.PublicKey, labAddr(sp)))
	if e != nil {
		t.Fatal(e)
	}
	st, _, _ := labDevice(t, sc)
	ct, _, _ := labDevice(t, cc)
	transfer := func(from, to *loopbackPacketDevice, p []byte) {
		t.Helper()
		select {
		case from.outbound <- p:
		case <-time.After(10 * time.Second):
			t.Fatal("send timeout")
		}
		select {
		case got := <-to.inbound:
			if !bytes.Equal(got, p) {
				t.Fatal("packet differs")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("receive timeout")
		}
	}
	for _, size := range []int{64, 1420} {
		p := labPacket(2, 1, size)
		copy(p[16:20], []byte{198, 18, 0, 53})
		transfer(ct, st, p)
		p = labPacket(1, 2, size)
		copy(p[12:16], []byte{198, 18, 0, 53})
		transfer(st, ct, p)
	}
}

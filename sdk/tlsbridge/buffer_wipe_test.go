// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"bytes"
	"testing"
)

func TestRelayPacketPoolWipesReleasedPayload(t *testing.T) {
	buf := new([MaxPacket + 1]byte)
	for i := range buf {
		buf[i] = 0x7b
	}
	releaseRelayPacket(relayPacket{buf: buf, n: 37})
	if !bytes.Equal(buf[:37], make([]byte, 37)) {
		t.Fatal("used packet bytes retained")
	}
	for _, b := range buf[37:] {
		if b != 0x7b {
			t.Fatal("release cleared outside used packet")
		}
	}
	// Use a second buffer: releasing the same buffer twice would put it into
	// the package-global pool twice, so two later relay packets could share
	// one backing array (this made TestRelayCoalescedBurstArrivesInOrder flaky).
	other := new([MaxPacket + 1]byte)
	for i := range other {
		other[i] = 0x7b
	}
	releaseRelayPacket(relayPacket{buf: other, n: len(other) + 1})
	if !bytes.Equal(other[:], make([]byte, len(other))) {
		t.Fatal("invalid packet length did not trigger full wipe")
	}
}

// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"testing"
)

func FuzzV11117MASQUEContext(f *testing.F) {
	for _, b := range [][]byte{nil, {0}, {1, 2}, {0, 1}, {0, 0, 1}, append([]byte{0}, bytes.Repeat([]byte{7}, MaxWirePacket)...), append([]byte{0}, bytes.Repeat([]byte{7}, MaxWirePacket+1)...)} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 100000 {
			t.Skip()
		}
		got, ok := parseContextDatagram(b)
		valid := len(b) >= 2 && b[0] == 0 && len(b)-1 <= MaxWirePacket
		if ok != valid {
			t.Fatalf("context accept mismatch length=%d", len(b))
		}
		if ok && !bytes.Equal(got, b[1:]) {
			t.Fatal("datagram corrupted")
		}
	})
}

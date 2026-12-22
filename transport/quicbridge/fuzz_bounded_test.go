// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"testing"
)

func FuzzReadBoundedPacket(f *testing.F) {
	f.Add([]byte("datagram"), 4)
	f.Add([]byte{}, 0)
	f.Fuzz(func(t *testing.T, in []byte, size int) {
		if size < 0 || size > 1<<16 {
			return
		}
		buf := make([]byte, size)
		n, err := readBoundedPacket(bytes.NewReader(in), buf)
		if n < 0 || n > size || (err == nil && !bytes.Equal(buf[:n], in[:n])) {
			t.Fatalf("n=%d size=%d err=%v", n, size, err)
		}
	})
}

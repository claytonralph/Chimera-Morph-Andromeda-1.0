// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"encoding/binary"
	"errors"
	"testing"
)

func FuzzTitanBatchLengths(f *testing.F) {
	f.Add([]byte{0, 1, 16, 0, 0, 5})
	f.Add([]byte{0, 0})
	f.Add([]byte{16, 1})
	f.Add([]byte{16, 0, 16, 0, 16, 0, 15, 248})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 32768 {
			return
		}
		backing := make([]byte, MaxPacket+1)
		batch := make([][]byte, 0, len(data)/2)
		valid := len(data) >= 2
		var total uint64
		for len(data) >= 2 {
			n := min(int(binary.BigEndian.Uint16(data)), len(backing))
			data = data[2:]
			batch = append(batch, backing[:n])
			if n == 0 || n > MaxPacket {
				valid = false
			}
			total += uint64(n + 2)
		}
		valid = valid && total <= maxBatchBytes
		n, e := framedBatchSize(batch)
		if valid {
			if e != nil || uint64(n) != total {
				t.Fatalf("valid size %d, got %d %v", total, n, e)
			}
		} else if n != 0 || !errors.Is(e, ErrPacketSize) {
			t.Fatalf("invalid accepted %d %v", n, e)
		}
	})
}

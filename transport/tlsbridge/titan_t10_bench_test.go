// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"crypto/tls"
	"errors"
	"testing"
)

// Invalid calls never reach TLS. No network or handshake is needed to measure
// the cost of rejecting caller-supplied slice descriptors.
func BenchmarkTitanRejectInvalidBatch(b *testing.B) {
	for _, tc := range []struct {
		name  string
		count int
	}{{"small", 4}, {"65536", 65536}, {"1048576", 1048576}} {
		b.Run(tc.name, func(b *testing.B) {
			s := &Session{conn: &tls.Conn{}}
			p := []byte{1, 2, 3, 4}
			batch := make([][]byte, tc.count)
			for i := range batch {
				batch[i] = p
			}
			if tc.count == 4 {
				for i := range batch {
					batch[i] = make([]byte, MaxPacket)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := s.WritePackets(batch); !errors.Is(err, ErrPacketSize) {
					b.Fatal(err)
				}
			}
		})
	}
}

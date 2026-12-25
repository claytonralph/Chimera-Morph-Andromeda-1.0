// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

// A burst that fills the relay queue must be split into batches that respect
// the framed size of the session's own format. Padding used to be left out of
// that size, so a busy padded session failed with ErrPacketSize and closed.
func TestRelayBurstKeepsSessionOpen(t *testing.T) {
	for _, tc := range []struct {
		name         string
		bucket, size int
		count        int
	}{
		{"plain full-size", 0, 1460, 48},
		{"padded full-size", PaddedBucket, 1460, 48},
		{"padded small", PaddedBucket, 1, 200},
		{"padded maximum", PaddedBucket, MaxPacket, 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			udp, err := net.DialUDP("udp4", nil, local.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			// The whole burst must fit: Windows' default buffer is smaller,
			// and a packet dropped by the system would never arrive.
			if err := udp.SetReadBuffer(4 << 20); err != nil {
				t.Fatal(err)
			}
			a, b := net.Pipe()
			sender := &Session{raw: a, conn: a, padBucket: tc.bucket}
			receiver := &Session{raw: b, conn: b, padBucket: tc.bucket}
			defer receiver.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- Relay(ctx, sender, udp) }()

			// Nothing reads the pipe yet, so the first write blocks and the
			// rest of the burst queues up for the following batches.
			for i := range tc.count {
				p := bytes.Repeat([]byte{byte(i + 1)}, tc.size)
				if _, err := local.WriteToUDP(p, udp.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(100 * time.Millisecond)
			// ReadPacket manages its own deadlines, so bound the test by closing.
			limit := time.AfterFunc(20*time.Second, func() { receiver.Close() })
			defer limit.Stop()
			buf := make([]byte, MaxPacket)
			for i := range tc.count {
				n, err := receiver.ReadPacket(buf)
				if err != nil {
					select {
					case relayErr := <-done:
						t.Fatalf("packet %d: %v; relay ended: %v", i, err, relayErr)
					case <-time.After(time.Second):
						t.Fatalf("packet %d: %v", i, err)
					}
				}
				if want := bytes.Repeat([]byte{byte(i + 1)}, tc.size); !bytes.Equal(buf[:n], want) {
					t.Fatalf("packet %d changed or out of order (%d bytes)", i, n)
				}
			}
			cancel()
			<-done
		})
	}
}

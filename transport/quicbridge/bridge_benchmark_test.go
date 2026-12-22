// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"testing"
	"time"
)

// Real mutually authenticated loopback QUIC, not a native VPN throughput test.
func BenchmarkR21BridgeRoundTrip(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
		gap  time.Duration
	}{
		{"datagram", 256, 0}, {"stream", 1420, 0}, {"paced-stream", 1420, 250 * time.Microsecond},
	} {
		b.Run(tc.name, func(b *testing.B) {
			ct, st := testTLS(b)
			ct.NextProtos = []string{ALPNLarge}
			st.NextProtos = []string{ALPNLarge}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				b.Fatal(err)
			}
			defer echo.Close()
			go func() {
				buf := make([]byte, MaxStreamPacket+1)
				for {
					n, a, e := echo.ReadFromUDP(buf)
					if e != nil {
						return
					}
					if _, e = echo.WriteToUDP(buf[:n], a); e != nil {
						return
					}
				}
			}()
			srv, err := ListenServerPinned("127.0.0.1:0", echo.LocalAddr().String(), st, fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0])))
			if err != nil {
				b.Fatal(err)
			}
			defer srv.Close()
			go srv.Serve(ctx)
			dc, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			cl, err := DialClient(dc, "127.0.0.1:0", srv.Addr().String(), ct)
			if err != nil {
				b.Fatal(err)
			}
			defer cl.Close()
			go cl.Serve(ctx)
			u, err := net.DialUDP("udp4", nil, cl.Addr().(*net.UDPAddr))
			if err != nil {
				b.Fatal(err)
			}
			defer u.Close()
			p := make([]byte, tc.size)
			got := make([]byte, MaxStreamPacket+1)
			b.ReportAllocs()
			b.SetBytes(int64(2 * tc.size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				p[0] = byte(i)
				p[len(p)-1] = byte(i >> 8)
				if tc.gap > 0 {
					time.Sleep(tc.gap)
				}
				_ = u.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err = u.Write(p); err != nil {
					b.Fatal(err)
				}
				n, err := u.Read(got)
				if err != nil || !bytes.Equal(p, got[:n]) {
					b.Fatalf("roundtrip len %d: %v", n, err)
				}
			}
			b.StopTimer()
		})
	}
}

// SPDX-License-Identifier: Apache-2.0

// Copyright (c) 2026 Chimera contributors
package quicbridge

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

// Opt-in relay-only benchmark, no TUN, no netem. Run alone, without -race,
// on an otherwise idle machine. Strict thresholds are for a qualified host.
func TestH3RelayPerformance(t *testing.T) {
	if os.Getenv("CHIMERA_H3_PERF") != "1" {
		t.Skip("set CHIMERA_H3_PERF=1 for hardware-sensitive relay measurements")
	}
	size := 1350
	if raw := os.Getenv("CHIMERA_H3_PERF_SIZE"); raw != "" {
		var err error
		size, err = strconv.Atoi(raw)
		if err != nil || size < 8 || size > MASQUELargePacket {
			t.Fatal("invalid CHIMERA_H3_PERF_SIZE")
		}
	}
	for _, reverse := range []bool{false, true} {
		prior := float64(0)
		for _, rate := range []int{40, 80, 150, 200} {
			t.Run(fmt.Sprintf("reverse=%t/rate=%d", reverse, rate), func(t *testing.T) {
				const duration = 3 * time.Second
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ct, st := masqueTestTLS(t)
				socket := func() *net.UDPConn {
					u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { u.Close() })
					_ = u.SetReadBuffer(4 << 20)
					_ = u.SetWriteBuffer(4 << 20)
					return u
				}
				upstream, local := socket(), socket()
				s, err := ListenMASQUEServerPinnedAdaptive("127.0.0.1:0", upstream.LocalAddr().String(), st, fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0])), false, true)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				serverDone := make(chan error, 1)
				go func() { serverDone <- s.Serve(ctx) }()
				c, err := DialMASQUEClientAdaptive(ctx, "127.0.0.1:0", s.Addr().String(), upstream.LocalAddr().String(), ct, false, true)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err = c.PinLocalSender(local.LocalAddr().String()); err != nil {
					t.Fatal(err)
				}
				clientDone := make(chan error, 1)
				go func() { clientDone <- c.Serve(ctx) }()
				defer func() {
					cancel()
					for _, done := range []chan error{clientDone, serverDone} {
						select {
						case err := <-done:
							if err != nil {
								t.Error(err)
							}
						case <-time.After(12 * time.Second):
							t.Error("relay shutdown timed out")
						}
					}
				}()
				_ = upstream.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err = local.WriteToUDP([]byte("warmup"), c.Addr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
				warm := make([]byte, 64)
				_, peer, err := upstream.ReadFromUDP(warm)
				if err != nil {
					t.Fatal(err)
				}
				source, sink, dest := local, upstream, c.Addr().(*net.UDPAddr)
				if reverse {
					source, sink, dest = upstream, local, peer
				}
				deadline := time.Now().Add(duration + 500*time.Millisecond)
				_ = sink.SetReadDeadline(deadline)
				received := make(chan int, 1)
				go func() {
					seen := make(map[uint64]struct{})
					b := make([]byte, 4096)
					for {
						n, _, e := sink.ReadFromUDP(b)
						if e != nil {
							break
						}
						if n == size {
							seen[binary.BigEndian.Uint64(b)] = struct{}{}
						}
					}
					received <- len(seen)
				}()
				payload := make([]byte, size)
				started := time.Now()
				sent := 0
				pps := float64(rate) * 1e6 / float64(8*size)
				for time.Since(started) < duration {
					want := int(time.Since(started).Seconds() * pps)
					if want <= sent {
						time.Sleep(100 * time.Microsecond)
						continue
					}
					if want > sent+32 {
						want = sent + 32
					}
					for sent < want {
						binary.BigEndian.PutUint64(payload, uint64(sent))
						if _, e := source.WriteToUDP(payload, dest); e != nil {
							t.Fatal(e)
						}
						sent++
					}
				}
				got := <-received
				offered := float64(sent*size*8) / duration.Seconds() / 1e6
				delivered := float64(got*size*8) / duration.Seconds() / 1e6
				ratio := float64(got) / float64(sent)
				t.Logf("H3COUNTERS size=%d client_tx=%+v server_tx=%+v client_rx=%+v server_rx=%+v", size, c.TransmitStats(), s.TransmitStats(), c.ReceiveStats(), s.ReceiveStats())
				t.Logf("H3PERF reverse=%t target=%d offered=%.2f delivered=%.2f sent=%d received=%d delivery=%.4f", reverse, rate, offered, delivered, sent, got, ratio)
				if os.Getenv("CHIMERA_H3_PERF_ENFORCE") == "1" {
					minimum := map[int]float64{40: .99, 80: .95, 150: .80, 200: .90}[rate]
					if offered < float64(rate)*.95 || ratio < minimum || delivered < prior {
						t.Errorf("performance gate failed: offered %.2f delivered %.2f ratio %.4f previous %.2f", offered, delivered, ratio, prior)
					}
				}
				prior = delivered
			})
		}
	}
}

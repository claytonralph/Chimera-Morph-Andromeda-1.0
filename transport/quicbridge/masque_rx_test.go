// SPDX-License-Identifier: Apache-2.0

// Copyright (c) 2026 Chimera contributors
package quicbridge

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestH3RXBoundedOverflowAndCancel(t *testing.T) {
	var stats masqueRXCounters
	q := newMasqueRXQueue(&stats)
	for i := 0; i < masqueRXCapacity+19; i++ {
		q.offer(masqueRXPacket{data: []byte{1}})
	}
	got := stats.snapshot()
	if got.Enqueued != masqueRXCapacity || got.Overflow != 19 || got.HighWater != masqueRXCapacity || got.QueueDepth != masqueRXCapacity {
		t.Fatalf("bad counters: %+v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := q.forward(ctx, false, false, func([]masqueRXPacket) (int, error) { t.Fatal("forwarded after cancellation"); return 0, nil }); err != nil {
		t.Fatal(err)
	}
	q.discard()
	got = stats.snapshot()
	if got.Abandoned != masqueRXCapacity || got.Forwarded != 0 || got.QueueDepth != 0 {
		t.Fatalf("bad cleanup: %+v", got)
	}
}
func TestH3RXPartialWriteDoesNotReplay(t *testing.T) {
	var stats masqueRXCounters
	q := newMasqueRXQueue(&stats)
	packets := []masqueRXPacket{{data: []byte{1}}, {data: []byte{2}}, {data: []byte{3}}}
	calls := 0
	err := q.writeBatch(context.Background(), packets, func(p []masqueRXPacket) (int, error) {
		calls++
		if calls == 1 {
			return 1, nil
		}
		if len(p) != 2 || p[0].data[0] != 2 {
			t.Fatal("replayed sent packet")
		}
		return 2, nil
	})
	if err != nil || calls != 2 || stats.snapshot().Forwarded != 3 {
		t.Fatalf("%v %d %+v", err, calls, stats.snapshot())
	}
}
func TestH3RXWriteErrorAndStaleAccounting(t *testing.T) {
	var stats masqueRXCounters
	q := newMasqueRXQueue(&stats)
	boom := errors.New("write failed")
	dest := &net.UDPAddr{}
	p := []masqueRXPacket{{dest: dest}, {dest: dest}, {dest: dest}}
	calls := 0
	err := q.writeBatch(context.Background(), p, func([]masqueRXPacket) (int, error) {
		calls++
		if calls == 1 {
			return 0, errMasqueRXStale
		}
		return 1, boom
	})
	got := stats.snapshot()
	if !errors.Is(err, boom) || got.Forwarded != 1 || got.Stale != 1 || got.WriteErrors != 1 || got.Abandoned != 1 {
		t.Fatalf("%v %+v", err, got)
	}
}
func TestH3RXNoProgress(t *testing.T) {
	var stats masqueRXCounters
	q := newMasqueRXQueue(&stats)
	if err := q.writeBatch(context.Background(), []masqueRXPacket{{}}, func([]masqueRXPacket) (int, error) { return 0, nil }); err == nil {
		t.Fatal("zero-progress writer accepted")
	}
}
func TestH3RXPinnedSenderFastPath(t *testing.T) {
	c := &MASQUEClient{}
	if err := c.PinLocalSender("127.0.0.1:52345"); err != nil {
		t.Fatal(err)
	}
	p := c.currentSender()
	for _, a := range []string{"127.0.0.1:52345", "[::ffff:127.0.0.1]:52345"} {
		if !c.acceptLocalAddrPort(netip.MustParseAddrPort(a)) || c.currentSender() != p {
			t.Fatal("pin not preserved")
		}
	}
	for _, a := range []string{"127.0.0.1:52346", "127.0.0.2:52345", "192.0.2.1:52345"} {
		if c.acceptLocalAddrPort(netip.MustParseAddrPort(a)) {
			t.Fatalf("accepted %s", a)
		}
	}
}
func TestH3RXRealUDPBatch(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			ip := net.IPv4(127, 0, 0, 1)
			if network == "udp6" {
				ip = net.IPv6loopback
			}
			sink, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
			if err != nil {
				if network == "udp6" {
					t.Skip(err)
				}
				t.Fatal(err)
			}
			defer sink.Close()
			for _, connected := range []bool{true, false} {
				var u *net.UDPConn
				if connected {
					u, err = net.DialUDP(network, nil, sink.LocalAddr().(*net.UDPAddr))
				} else {
					u, err = net.ListenUDP(network, &net.UDPAddr{IP: ip})
				}
				if err != nil {
					t.Fatal(err)
				}
				dest := sink.LocalAddr().(*net.UDPAddr)
				if connected {
					dest = nil
				}
				p := []masqueRXPacket{{[]byte{1}, dest}, {[]byte{2}, dest}, {[]byte{3}, dest}}
				var stats masqueRXCounters
				q := newMasqueRXQueue(&stats)
				if err = q.writeBatch(context.Background(), p, masqueUDPBatch(u)); err != nil {
					u.Close()
					t.Fatal(err)
				}
				u.Close()
				_ = sink.SetReadDeadline(time.Now().Add(time.Second))
				for i := 1; i <= 3; i++ {
					b := make([]byte, 8)
					n, _, err := sink.ReadFromUDP(b)
					if err != nil || n != 1 || b[0] != byte(i) {
						t.Fatalf("packet %d: %v %v", i, b, err)
					}
				}
			}
		})
	}
}

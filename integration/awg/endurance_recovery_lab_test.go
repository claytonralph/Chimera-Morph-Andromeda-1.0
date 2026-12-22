// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"bytes"
	"fmt"
	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Local test proxy drops replies only during a controlled interval.
func TestEnduranceReceiveBlackoutRecovery(t *testing.T) {
	for _, tc := range []struct {
		name string
		bind func() awgconn.Bind
	}{
		{"default", awgconn.NewDefaultBind}, {"standard", func() awgconn.Bind { return awgconn.NewStdNetBind() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, e := GenerateKeyPair()
			if e != nil {
				t.Fatal(e)
			}
			b, e := GenerateKeyPair()
			if e != nil {
				t.Fatal(e)
			}
			port := labUDPPort(t)
			serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
			proxy, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if e != nil {
				t.Fatal(e)
			}
			var drop atomic.Bool
			var dropped atomic.Uint64
			done := make(chan struct{})
			go func() {
				defer close(done)
				buf := make([]byte, 65536)
				var client *net.UDPAddr
				for {
					n, src, err := proxy.ReadFromUDP(buf)
					if err != nil {
						return
					}
					if src.Port == serverAddr.Port && src.IP.Equal(serverAddr.IP) {
						if drop.Load() {
							dropped.Add(1)
							continue
						}
						if client != nil {
							_, _ = proxy.WriteToUDP(buf[:n], client)
						}
					} else {
						client = src
						_, _ = proxy.WriteToUDP(buf[:n], serverAddr)
					}
				}
			}()
			defer func() { proxy.Close(); <-done }()
			sc, e := ParseConfig(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.203.71.1/24\nMTU = 1420\nListenPort = %d\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.203.71.2/32\n", a.PrivateKey, port, b.PublicKey))
			if e != nil {
				t.Fatal(e)
			}
			cc, e := ParseConfig(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.203.71.2/24\nMTU = 1420\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.203.71.1/32\nEndpoint = %s\nPersistentKeepalive = 25\n", b.PrivateKey, a.PublicKey, proxy.LocalAddr()))
			if e != nil {
				t.Fatal(e)
			}
			st, _, _ := labDevice(t, sc)
			ct, _, _ := labDeviceWithBind(t, cc, tc.bind())
			pkt := func(src, dst, seq byte) []byte {
				p := labPacket(src, dst, 84)
				p[13] = 203
				p[14] = 71
				p[17] = 203
				p[18] = 71
				p[28] = seq
				return p
			}
			send := func(d *loopbackPacketDevice, p []byte) {
				t.Helper()
				select {
				case d.outbound <- p:
				case <-time.After(5 * time.Second):
					t.Fatal("submit timeout")
				}
			}
			recv := func(d *loopbackPacketDevice, p []byte) {
				t.Helper()
				select {
				case got := <-d.inbound:
					if !bytes.Equal(got, p) {
						t.Fatal("packet mismatch")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("delivery timeout")
				}
			}
			for i := byte(0); i < 10; i++ {
				p := pkt(2, 1, i)
				send(ct, p)
				recv(st, p)
				p = pkt(1, 2, i)
				send(st, p)
				recv(ct, p)
			}
			drop.Store(true)
			for i := byte(10); i < 20; i++ {
				p := pkt(2, 1, i)
				send(ct, p)
				recv(st, p)
				send(st, pkt(1, 2, i))
			}
			deadline := time.Now().Add(3 * time.Second)
			for dropped.Load() < 10 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if dropped.Load() < 10 {
				t.Fatalf("blackout not exercised: %d drops", dropped.Load())
			}
			select {
			case <-ct.inbound:
				t.Fatal("reply escaped blackout")
			case <-time.After(150 * time.Millisecond):
			}
			drop.Store(false)
			for i := byte(20); i < 70; i++ {
				p := pkt(2, 1, i)
				send(ct, p)
				recv(st, p)
				p = pkt(1, 2, i)
				send(st, p)
				recv(ct, p)
			}
			t.Logf("60 exchanges, 10 forward deliveries during reply blackout, %d encrypted replies dropped, recovered without restart", dropped.Load())
		})
	}
}

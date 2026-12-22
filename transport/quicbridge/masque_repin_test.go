// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestV1180SenderRePinAfterIdle(t *testing.T) {
	var c MASQUEClient
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10000}
	b := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000}
	now := time.Now()
	if !c.acceptSenderLocked(a, now) {
		t.Fatal("first source refused")
	}
	if c.acceptSenderLocked(b, now.Add(time.Millisecond)) {
		t.Fatal("premature re-pin")
	}
	if !c.acceptSenderLocked(b, now.Add(masqueSenderIdle+time.Millisecond)) {
		t.Fatal("stale local port not released")
	}
	if c.sender.Port != 20000 {
		t.Fatal("re-pin not recorded")
	}
}
func TestV1180MASQUEIPv6PathRFC9298(t *testing.T) {
	p := targetPath(&net.UDPAddr{IP: net.ParseIP("::1"), Port: 53})
	if !strings.Contains(p, "%3A%3A1/53/") {
		t.Fatalf("incorrect IPv6 path %q", p)
	}
}

func TestV1180MASQUEOversizeCountAndRePin(t *testing.T) {
	_, c, _, _ := startV1180Pair(t)
	a := v1180Sender(t)
	b := v1180Sender(t)
	target := c.Addr().(*net.UDPAddr)
	if err := v1180Packet(t, a, target, []byte("first"), 2*time.Second); err != nil {
		t.Fatal(err)
	}
	// Recent conflicting local source is rejected rather than hijacking replies.
	if err := v1180Packet(t, b, target, []byte("too-soon"), 100*time.Millisecond); err == nil {
		t.Fatal("accepted competing live sender")
	}
	time.Sleep(masqueSenderIdle + 150*time.Millisecond)
	if err := v1180Packet(t, b, target, []byte("rebind"), 2*time.Second); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	_, err := b.WriteToUDP(make([]byte, MaxWirePacket+1), target)
	if err != nil {
		t.Fatal(err)
	}
	limit := time.Now().Add(time.Second)
	for time.Now().Before(limit) && c.OversizeDrops() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if c.OversizeDrops() == 0 {
		t.Fatal("oversize UDP traffic had no drop counter")
	}
}

func TestV1180MASQUEPerCertificateSessionLimit(t *testing.T) {
	ct, st := masqueTestTLS(t)
	echo := startEcho(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	fp := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	s, err := ListenMASQUEServerPinned("127.0.0.1:0", echo.LocalAddr().String(), st, fp)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go func() { _ = s.Serve(ctx) }()
	var clients []*MASQUEClient
	defer func() {
		for _, c := range clients {
			c.Close()
		}
	}()
	for i := 0; i < masqueMaxPerIdentity; i++ {
		c, err := DialMASQUEClient(ctx, "127.0.0.1:0", s.Addr().String(), echo.LocalAddr().String(), ct)
		if err != nil {
			t.Fatal("within quota:", err)
		}
		clients = append(clients, c)
	}
	if c, err := DialMASQUEClient(ctx, "127.0.0.1:0", s.Addr().String(), echo.LocalAddr().String(), ct); err == nil {
		c.Close()
		t.Fatal("fifth session escaped per-identity limit")
	}
	clients[0].Close()
	limit := time.Now().Add(2 * time.Second)
	for {
		c, err := DialMASQUEClient(ctx, "127.0.0.1:0", s.Addr().String(), echo.LocalAddr().String(), ct)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(limit) {
			t.Fatal("freed slot not reclaimed:", err)
		}
		time.Sleep(40 * time.Millisecond)
	}
}

func TestV1180MASQUEServerDaemonRefusedThenRecovered(t *testing.T) {
	ct, st := masqueTestTLS(t)
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := echo.LocalAddr().String()
	makeEcho := func(u *net.UDPConn) {
		go func() {
			var b [1500]byte
			for {
				n, s, e := u.ReadFromUDP(b[:])
				if e != nil {
					return
				}
				_, _ = u.WriteToUDP(b[:n], s)
			}
		}()
	}
	makeEcho(echo)
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	fp := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	server, err := ListenMASQUEServerPinned("127.0.0.1:0", addr, st, fp)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Serve(ctx) }()
	c, err := DialMASQUEClient(ctx, "127.0.0.1:0", server.Addr().String(), addr, ct)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { _ = c.Serve(ctx) }()
	local := v1180Sender(t)
	target := c.Addr().(*net.UDPAddr)
	if err := v1180Packet(t, local, target, []byte("initial"), time.Second); err != nil {
		t.Fatal(err)
	}
	echo.Close()
	// Deliver during outage, forcing ECONNREFUSED on the connected UDP socket.
	_, _ = local.WriteToUDP([]byte("offline"), target)
	time.Sleep(150 * time.Millisecond)
	echo, err = net.ListenUDP("udp", mustResolveV1180(t, addr))
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	makeEcho(echo)
	deadline := time.Now().Add(4 * time.Second)
	for {
		if err := v1180Packet(t, local, target, []byte("restored"), 400*time.Millisecond); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not survive ECONNREFUSED")
		}
	}
}

func TestV1180MASQUEReconnectKeepsLocalSocket(t *testing.T) {
	ct, st := masqueTestTLS(t)
	echo := startEcho(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	fp := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	create := func(addr string) *MASQUEServer {
		s, err := ListenMASQUEServerPinned(addr, echo.LocalAddr().String(), st, fp)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = s.Serve(ctx) }()
		return s
	}
	s := create("127.0.0.1:0")
	addr := s.Addr().String()
	c, err := DialMASQUEClient(ctx, "127.0.0.1:0", addr, echo.LocalAddr().String(), ct)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { _ = c.Serve(ctx) }()
	local := v1180Sender(t)
	target := c.Addr().(*net.UDPAddr)
	if err := v1180Packet(t, local, target, []byte("start"), time.Second); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = create(addr)
	defer s.Close()
	deadline := time.Now().Add(6 * time.Second)
	for {
		if err := v1180Packet(t, local, target, []byte("reconnected"), 500*time.Millisecond); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("HTTP3 did not automatically reconnect without local port rebind")
		}
	}
	if !c.Connected() {
		t.Fatal("client did not mark reconnected session healthy")
	}
}

// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestDoorSessionsLimits(t *testing.T) {
	d := &doorSessions{max: 2, byDevice: map[[32]byte][]*doorSession{}}
	a, b := [32]byte{1}, [32]byte{2}
	ended := 0
	end := func() { ended++ }
	ra, err := d.claim(a, end)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.claim(b, end); err != nil {
		t.Fatal(err)
	}
	if _, err := d.claim([32]byte{3}, end); err != ErrEndpointBusy {
		t.Fatal("a third device got in past the limit")
	}
	// A full listener still lets a device replace its own session.
	if _, err := d.claim(a, end); err != nil || ended != 1 || d.count() != 2 {
		t.Fatalf("device could not replace its session: %v ended=%d count=%d", err, ended, d.count())
	}
	ra() // the evicted session finishing late changes nothing
	if d.count() != 2 {
		t.Fatalf("late release miscounted: %d", d.count())
	}
}

func TestDoorAdmitsADeviceAndRelaysBothWays(t *testing.T) {
	f := doorCredentials(t)
	serverEP, serverPeer := makeEndpoint(t)
	clientEP, clientPeer := makeEndpoint(t)
	m, addr := doorListener(t, f, serverEP, true)
	// A visitor holding a connection open does not keep the device out.
	idle, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: f.sitePool, ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, err := StartClientDoor(ctx, addr, "127.0.0.1", f.client, f.sitePool, clientEP, time.Minute, true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	waitFor(t, func() bool { return m.Stats().Admitted == 1 })
	buf := make([]byte, MaxPacket)
	for _, size := range []int{1, 300, 1420, MaxPacket} {
		out := bytes.Repeat([]byte{byte(size)}, size)
		if _, err := clientPeer.WriteToUDP(out, &clientEP.Local); err != nil {
			t.Fatal(err)
		}
		serverPeer.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, from, err := serverPeer.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], out) {
			t.Fatalf("up %d: %d %v", size, n, err)
		}
		if _, err := serverPeer.WriteToUDP(out, from); err != nil {
			t.Fatal(err)
		}
		clientPeer.SetReadDeadline(time.Now().Add(3 * time.Second))
		if n, _, err = clientPeer.ReadFromUDP(buf); err != nil || !bytes.Equal(buf[:n], out) {
			t.Fatalf("down %d: %d %v", size, n, err)
		}
	}
}

// A device that reconnects (new network, Autopilot race) is let in at once
// beside its old session, and beyond the per-device limit its oldest
// session gives way.
func TestDoorNewestSessionOfADeviceWins(t *testing.T) {
	f := doorCredentials(t)
	serverEP, _ := makeEndpoint(t)
	m, addr := doorListener(t, f, serverEP, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var workers []*ClientWorker
	for i := 0; i < maxSessionsPerDevice+1; i++ {
		ep, _ := makeEndpoint(t)
		w, err := StartClientDoor(ctx, addr, "127.0.0.1", f.client, f.sitePool, ep, time.Minute, true)
		if err != nil {
			t.Fatalf("session %d refused: %v", i, err)
		}
		defer w.Close()
		workers = append(workers, w)
	}
	select {
	case <-workers[0].Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the oldest session was not ended")
	}
	waitFor(t, func() bool { return m.Stats().Active == maxSessionsPerDevice })
	for _, w := range workers[1:] {
		if !w.Running() {
			t.Fatal("a newer session was ended")
		}
	}
}

// One address may hold at most doorMaxPerSource of the shared slots, so a
// single host cannot fill them all and lock devices out of the door.
func TestDoorOneAddressCannotTakeEverySlot(t *testing.T) {
	f := doorCredentials(t)
	serverEP, _ := makeEndpoint(t)
	m, addr := doorListenerVisitors(t, f, serverEP, doorMaxPerSource+8)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range doorMaxPerSource {
		c, err := net.Dial("tcp4", addr) // says nothing: holds a handshake slot
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	waitFor(t, func() bool { return m.sourceCount() == doorMaxPerSource })
	extra, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	waitFor(t, func() bool { return m.Stats().CapacityRejected == 1 })
	extra.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection beyond the per-address limit was served")
	}
	// Freed slots are usable again, and every slot is returned.
	held[0].Close()
	waitFor(t, func() bool { return m.sourceCount() == doorMaxPerSource-1 })
	again, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	held = append(held, again)
	waitFor(t, func() bool { return m.sourceCount() == doorMaxPerSource })
	if got := m.Stats().CapacityRejected; got != 1 {
		t.Fatalf("capacity refusals: %d, want 1", got)
	}
	for _, c := range held {
		c.Close()
	}
	held = nil
	waitFor(t, func() bool { return m.sourceCount() == 0 && len(m.slots) == 0 })
}

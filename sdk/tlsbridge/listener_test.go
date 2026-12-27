// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func stopManaged(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not join")
	}
}

func TestManagedExclusiveAdmission(t *testing.T) {
	f := credentials(t)
	ep, peer := makeEndpoint(t)
	m, addr, cancel, done := managed(t, f, ep, 8, time.Minute)
	s, e := dialManaged(t, addr, f)
	if e != nil {
		t.Fatal(e)
	}
	if other, e := dialManaged(t, addr, f); e == nil || other != nil {
		t.Fatal("duplicate owner admitted")
	}
	waitFor(t, func() bool { return m.Stats().AdmissionRejected == 1 })
	payload := []byte("first session still working")
	if e = s.WritePacket(payload); e != nil {
		t.Fatal(e)
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, MaxPacket)
	n, from, e := peer.ReadFromUDP(buf)
	if e != nil || !bytes.Equal(buf[:n], payload) || from.String() != ep.Local.String() {
		t.Fatalf("delivery %d %v %v", n, from, e)
	}
	if _, e = peer.WriteToUDP(payload, &ep.Local); e != nil {
		t.Fatal(e)
	}
	s.conn.SetReadDeadline(time.Now().Add(time.Second))
	n, e = s.ReadPacket(buf)
	if e != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("reverse %d %v", n, e)
	}
	s.Close()
	waitFor(t, func() bool { return !m.owned.Load() })
	s2, e := dialManaged(t, addr, f)
	if e != nil {
		t.Fatal(e)
	}
	waitFor(t, func() bool { return m.Stats().Admitted == 2 })
	stopManaged(t, cancel, done)
	if _, e = s2.ReadPacket(buf); e == nil {
		t.Fatal("session alive after listener stopped")
	}
	stats := m.Stats()
	if stats.Active != 0 || stats.Admitted != 2 || stats.Ended != 2 {
		t.Fatalf("%+v", stats)
	}
	if stats.Relay.TLSReadPackets == 0 || stats.Relay.UDPWritePackets == 0 || stats.Relay.UDPReadPackets == 0 || stats.Relay.TLSWritePackets == 0 {
		t.Fatalf("listener did not expose both forwarding directions: %+v", stats.Relay)
	}
}

func TestManagedCapacityAndCancellation(t *testing.T) {
	f := credentials(t)
	ep, _ := makeEndpoint(t)
	m, addr, cancel, done := managed(t, f, ep, 1, time.Minute)
	raw, e := net.Dial("tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	waitFor(t, func() bool { return len(m.slots) == 1 })
	if s, e := dialManaged(t, addr, f); e == nil || s != nil {
		t.Fatal("capacity exceeded")
	}
	waitFor(t, func() bool { return m.Stats().CapacityRejected == 1 })
	stopManaged(t, cancel, done)
	raw.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = raw.Read(make([]byte, 1)); e == nil {
		t.Fatal("handshake left open")
	}
	if len(m.slots) != 0 || m.owned.Load() {
		t.Fatal("listener resource leak")
	}
}

func TestManagedIdleAndReacquire(t *testing.T) {
	f := credentials(t)
	ep, _ := makeEndpoint(t)
	m, addr, cancel, done := managed(t, f, ep, 4, 80*time.Millisecond)
	s, e := dialManaged(t, addr, f)
	if e != nil {
		t.Fatal(e)
	}
	s.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, e = s.ReadPacket(make([]byte, MaxPacket)); e == nil {
		t.Fatal("idle connection survived")
	}
	waitFor(t, func() bool { return !m.owned.Load() })
	if _, e = dialManaged(t, addr, f); e != nil {
		t.Fatal(e)
	}
	stopManaged(t, cancel, done)
}

func TestManagedBindFailureBeforeReady(t *testing.T) {
	f := credentials(t)
	ep, _ := makeEndpoint(t)
	hold, e := net.ListenUDP("udp4", &ep.Local)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Close()
	m, addr, cancel, done := managed(t, f, ep, 4, time.Minute)
	if s, e := dialManaged(t, addr, f); s != nil || e == nil {
		t.Fatal("admitted without UDP ownership")
	}
	waitFor(t, func() bool { return m.Stats().AdmissionRejected == 1 && !m.owned.Load() })
	hold.Close()
	if _, e = dialManaged(t, addr, f); e != nil {
		t.Fatal(e)
	}
	stopManaged(t, cancel, done)
}

func TestManagedUnauthorisedCannotOwn(t *testing.T) {
	f := credentials(t)
	ep, _ := makeEndpoint(t)
	m, addr, cancel, done := managed(t, f, ep, 4, time.Minute)
	bad := f
	bad.client = f.other
	if s, e := dialManaged(t, addr, bad); s != nil || e == nil {
		t.Fatal("unauthorised accepted")
	}
	waitFor(t, func() bool { return m.Stats().AuthOrHandshakeFailed == 1 })
	if m.owned.Load() {
		t.Fatal("unauthorised acquired endpoint")
	}
	if _, e := dialManaged(t, addr, f); e != nil {
		t.Fatal(e)
	}
	stopManaged(t, cancel, done)
}

func TestManagedClientRelay(t *testing.T) {
	f := credentials(t)
	serverEP, serverPeer := makeEndpoint(t)
	clientEP, clientPeer := makeEndpoint(t)
	m, addr, cancel, done := managed(t, f, serverEP, 8, time.Minute)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	worker, err := StartClient(ctx, addr, "localhost", f.client, f.roots, clientEP, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	clientDone := make(chan error, 1)
	go func() { clientDone <- worker.Wait() }()
	waitFor(t, func() bool { return m.Stats().Admitted == 1 })
	for _, dir := range []struct {
		src, dst *net.UDPConn
		relay    net.UDPAddr
	}{{clientPeer, serverPeer, clientEP.Local}, {serverPeer, clientPeer, serverEP.Local}} {
		p := bytes.Repeat([]byte{7}, 1420)
		if _, e := dir.src.WriteToUDP(p, &dir.relay); e != nil {
			t.Fatal(e)
		}
		dir.dst.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, MaxPacket)
		n, _, e := dir.dst.ReadFromUDP(buf)
		if e != nil || !bytes.Equal(buf[:n], p) {
			t.Fatalf("managed relay %d %v", n, e)
		}
	}
	stop()
	select {
	case e := <-clientDone:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("client did not stop")
	}
	stopManaged(t, cancel, done)
}

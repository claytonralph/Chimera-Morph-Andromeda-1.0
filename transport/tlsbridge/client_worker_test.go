// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

// The subprocess uses a separate OS socket table entry, not a Go mutex.
func TestUDPBindHelper(t *testing.T) {
	raw := os.Getenv("CHIMERA_TEST_BIND_ENDPOINT")
	if raw == "" {
		return
	}
	a, e := net.ResolveUDPAddr("udp4", raw)
	if e != nil {
		t.Fatal(e)
	}
	u, e := net.ListenUDP("udp4", a)
	if e == nil {
		u.Close()
	}
	if (e == nil) != (os.Getenv("CHIMERA_TEST_BIND_EXPECT") == "free") {
		t.Fatalf("unexpected bind result: %v", e)
	}
}

func TestClientWorkerCancelledStartup(t *testing.T) {
	f := credentials(t)
	ep, _ := makeEndpoint(t)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		w *ClientWorker
		e error
	}
	ch := make(chan result, 1)
	go func() {
		w, e := StartClient(ctx, ln.Addr().String(), "localhost", f.client, f.roots, ep, time.Minute)
		ch <- result{w, e}
	}()
	raw, e := ln.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	cancel()
	select {
	case r := <-ch:
		if r.w != nil || r.e == nil {
			t.Fatal("cancelled startup returned a worker")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled startup blocked")
	}
	hold, e := net.ListenUDP("udp4", &ep.Local)
	if e != nil {
		t.Fatal("cancelled startup left socket", e)
	}
	hold.Close()
}

func TestClientWorkerBindFailureClosesAdmission(t *testing.T) {
	f := credentials(t)
	serverEP, _ := makeEndpoint(t)
	clientEP, _ := makeEndpoint(t)
	m, addr, cancel, done := managed(t, f, serverEP, 8, time.Minute)
	defer stopManaged(t, cancel, done)
	hold, e := net.ListenUDP("udp4", &clientEP.Local)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Close()
	w, e := StartClient(context.Background(), addr, "localhost", f.client, f.roots, clientEP, time.Minute)
	if e == nil || w != nil {
		t.Fatal("ready without local endpoint ownership")
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("client error: %v; listener: %+v", e, m.Stats())
		}
	})
	waitFor(t, func() bool { s := m.Stats(); return s.Admitted == 1 && s.Ended == 1 && s.Active == 0 })
}

func TestClientWorkerNoImplicitReconnect(t *testing.T) {
	f := credentials(t)
	serverEP, _ := makeEndpoint(t)
	clientEP, _ := makeEndpoint(t)
	_, addr, cancel, done := managed(t, f, serverEP, 8, time.Minute)
	w, e := StartClient(context.Background(), addr, "localhost", f.client, f.roots, clientEP, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	stopManaged(t, cancel, done)
	select {
	case <-w.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("terminal remote failure not observed")
	}
	if w.Running() || w.Wait() == nil {
		t.Fatal("false healthy state")
	}
	hold, e := net.ListenUDP("udp4", &clientEP.Local)
	if e != nil {
		t.Fatal("endpoint retained", e)
	}
	hold.Close()
}

func TestClientWorkerRejectsWrongLocalSender(t *testing.T) {
	f := credentials(t)
	serverEP, serverPeer := makeEndpoint(t)
	clientEP, clientPeer := makeEndpoint(t)
	_, addr, cancel, done := managed(t, f, serverEP, 8, time.Minute)
	defer stopManaged(t, cancel, done)
	w, e := StartClient(context.Background(), addr, "localhost", f.client, f.roots, clientEP, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	wrong := udpBound(t)
	if _, e = wrong.WriteToUDP([]byte("wrong"), &clientEP.Local); e != nil {
		t.Fatal(e)
	}
	if _, e = clientPeer.WriteToUDP([]byte("right"), &clientEP.Local); e != nil {
		t.Fatal(e)
	}
	serverPeer.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, MaxPacket)
	n, _, e := serverPeer.ReadFromUDP(buf)
	if e != nil || string(buf[:n]) != "right" {
		t.Fatalf("unexpected payload %q %v", buf[:n], e)
	}
	serverPeer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _, e = serverPeer.ReadFromUDP(buf); e == nil {
		t.Fatalf("unexpected extra payload %q", buf[:n])
	}
}

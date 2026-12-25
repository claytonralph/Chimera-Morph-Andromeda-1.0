// SPDX-License-Identifier: Apache-2.0

package tlsbridge

//lint:file-ignore SA1012 these tests pass nil contexts on purpose to prove they are rejected

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestServeNilListenerOwnerClosesListener(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := (*Listener)(nil).Serve(context.Background(), ln); err == nil {
		t.Fatal("nil listener owner accepted")
	}
	if _, err := ln.Accept(); err == nil {
		t.Fatal("nil owner retained listener")
	}
}

func TestPublicEntryPointsRejectNilContexts(t *testing.T) {
	f := credentials(t)
	ep, _ := makeEndpoint(t)
	if w, err := StartClient(nil, "127.0.0.1:1", "localhost", f.client, f.roots, ep, time.Minute); w != nil || err == nil {
		t.Fatal("nil client context accepted", err)
	}
	if _, err := ep.dialContext(nil); err == nil {
		t.Fatal("nil UDP dial context accepted")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := NewListener(ListenerConfig{Certificate: f.server, Roots: f.roots, Pins: [][32]byte{f.pin}, Endpoint: ep, MaxConnections: 1, ReadIdle: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.Serve(nil, ln); err == nil {
		t.Fatal("nil serve context accepted")
	}
	if _, err := ln.Accept(); err == nil {
		t.Fatal("listener ownership leaked after nil context")
	}
}

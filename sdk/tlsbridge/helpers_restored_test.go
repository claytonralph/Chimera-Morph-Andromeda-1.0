// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"context"
	"net"
	"testing"
	"time"
)

func (l *Listener) sourceCount() int {
	l.sourcesMu.Lock()
	defer l.sourcesMu.Unlock()
	n := 0
	for _, v := range l.sources {
		n += v
	}
	return n
}

func managed(t *testing.T, f fixture, ep Endpoint, limit int, idle time.Duration) (*Listener, string, context.CancelFunc, <-chan error) {
	t.Helper()
	m, e := NewListener(ListenerConfig{Certificate: f.server, Roots: f.roots, Pins: [][32]byte{f.pin}, Endpoint: ep, MaxConnections: limit, ReadIdle: idle})
	if e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); ln.Close() })
	return m, ln.Addr().String(), cancel, done
}

func dialManaged(t *testing.T, addr string, f fixture) (*Session, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s, e := Dial(ctx, addr, "localhost", f.client, f.roots)
	if s != nil {
		t.Cleanup(func() { s.Close() })
	}
	return s, e
}

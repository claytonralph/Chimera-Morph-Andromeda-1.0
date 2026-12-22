// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestV1194MASQUEReconnectClearsStaleLastError(t *testing.T) {
	ct, st := masqueTestTLS(t)
	echo := startEcho(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pin := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	create := func(addr string) *MASQUEServer {
		s, err := ListenMASQUEServerPinned(addr, echo.LocalAddr().String(), st, pin)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = s.Serve(ctx) }()
		return s
	}
	server := create("127.0.0.1:0")
	addr := server.Addr().String()
	client, err := DialMASQUEClient(ctx, "127.0.0.1:0", addr, echo.LocalAddr().String(), ct)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() { _ = client.Serve(ctx) }()
	local := v1180Sender(t)
	dest := client.Addr().String()
	target := mustResolveV1180(t, dest)
	if err := v1180Packet(t, local, target, []byte("before"), 2*time.Second); err != nil {
		t.Fatal(err)
	}
	server.Close()
	// Injected sentinel simulates the last publicly visible connection error.
	client.setError(errors.New("prior connection failure"))
	server = create(addr)
	defer server.Close()
	deadline := time.Now().Add(9 * time.Second)
	for {
		if err := v1180Packet(t, local, target, []byte("after"), 350*time.Millisecond); err == nil && client.Connected() {
			if msg := client.LastError(); msg != "" {
				t.Fatalf("connected client reported stale error: %q", msg)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("MASQUE failed to reconnect and clear error", client.LastError())
		}
	}
}

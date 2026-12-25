// SPDX-License-Identifier: Apache-2.0

// Package conformance supplies reusable backend contract tests. A fixture must
// use fresh, exclusively owned resources for each invocation.
package conformance

import (
	"context"
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"testing"
)

type Factory func(*testing.T) c.Backend

// RunKeyManager checks an already configured peer. Key-only adapters need not
// expose independent peer mutation merely to qualify key actuation.
func RunKeyManager(t *testing.T, makeBackend Factory, peer c.PeerID) {
	ctx := context.Background()
	b := makeBackend(t)
	t.Cleanup(func() { _ = b.Close(ctx) })
	if !b.Capabilities().Has(c.CapabilityKeys) {
		t.Skip("optional key capability absent")
	}
	must(t, c.CheckCapabilities(b, c.CapabilityKeys), nil)
	k := b.(c.KeyManager)
	must(t, b.Start(ctx, 1, c.CapabilityKeys), nil)
	before, e := k.ReadPeerSecret(ctx, 1, peer)
	must(t, e, nil)
	secret := before
	secret[0] ^= 0xff
	if secret == ([32]byte{}) {
		secret[1] = 1
	}
	must(t, k.WritePeerSecret(ctx, 2, peer, secret), c.ErrStaleGeneration)
	must(t, k.WritePeerSecret(ctx, 1, peer, secret), nil)
	got, e := k.ReadPeerSecret(ctx, 1, peer)
	must(t, e, nil)
	if got != secret {
		t.Fatal("key actuation mismatch")
	}
	must(t, k.WritePeerSecret(ctx, 1, peer, before), nil)
	must(t, b.Stop(ctx, 1), nil)
	_, e = k.ReadPeerSecret(ctx, 1, peer)
	must(t, e, c.ErrInactive)
}

func must(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
func Run(t *testing.T, makeBackend Factory) {
	ctx := context.Background()
	t.Run("capability-declaration", func(t *testing.T) {
		b := makeBackend(t)
		t.Cleanup(func() { _ = b.Close(ctx) })
		must(t, c.CheckCapabilities(b, 0), nil)
	})
	t.Run("lifecycle", func(t *testing.T) {
		b := makeBackend(t)
		t.Cleanup(func() { _ = b.Close(ctx) })
		must(t, b.Start(ctx, 0, 0), c.ErrInvalidGeneration)
		must(t, b.Start(ctx, 1, 1<<63), c.ErrUnsupported)
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		must(t, b.Start(cancelled, 1, 0), context.Canceled)
		must(t, b.Start(ctx, 1, 0), nil)
		h, e := b.Health(ctx, 1)
		must(t, e, nil)
		if h.Generation != 1 || h.State == c.StateDisconnected {
			t.Fatalf("bad health: %+v", h)
		}
		must(t, b.Start(ctx, 2, 0), c.ErrActive)
		must(t, b.Stop(cancelled, 1), context.Canceled)
		must(t, b.Stop(ctx, 2), c.ErrStaleGeneration)
		must(t, b.Stop(ctx, 1), nil)
		must(t, b.Stop(ctx, 1), nil)
		h, e = b.Health(ctx, 1)
		must(t, e, nil)
		if h.State != c.StateDisconnected {
			t.Fatalf("stop health: %+v", h)
		}
		must(t, b.Start(ctx, 1, 0), c.ErrStaleGeneration)
		must(t, b.Start(ctx, 2, 0), nil)
		must(t, b.Stop(ctx, 1), c.ErrStaleGeneration)
		_, e = b.Health(ctx, 1)
		must(t, e, c.ErrStaleGeneration)
		must(t, b.Close(ctx), nil)
		must(t, b.Close(ctx), nil)
		must(t, b.Start(ctx, 3, 0), c.ErrClosed)
	})
	t.Run("capability-negotiation", func(t *testing.T) {
		b := makeBackend(t)
		t.Cleanup(func() { _ = b.Close(ctx) })
		for _, cap := range []c.Capability{c.CapabilityPeers, c.CapabilityKeys, c.CapabilityOpaquePackets, c.CapabilityEvents, c.CapabilityNativeMorph, c.CapabilityNativeGenome} {
			e := c.CheckCapabilities(b, cap)
			if b.Capabilities().Has(cap) {
				must(t, e, nil)
			} else {
				must(t, e, c.ErrUnsupported)
				must(t, b.Start(ctx, 1, cap), c.ErrUnsupported)
			}
		}
		must(t, b.Start(ctx, 1, 0), nil)
	})
	t.Run("events", func(t *testing.T) {
		b := makeBackend(t)
		t.Cleanup(func() { _ = b.Close(ctx) })
		if !b.Capabilities().Has(c.CapabilityEvents) {
			t.Skip("optional event capability absent")
		}
		s := b.(c.EventSource)
		must(t, b.Start(ctx, 1, c.CapabilityEvents), nil)
		must(t, b.Stop(ctx, 1), nil)
		ev, e := s.Events(ctx, 1, 0)
		must(t, e, nil)
		if len(ev) < 2 || ev[0].Kind != c.EventStarted || ev[len(ev)-1].Kind != c.EventStopped {
			t.Fatalf("invalid lifecycle events: %+v", ev)
		}
		for i, v := range ev {
			if v.Generation != 1 || v.Sequence != uint64(i+1) {
				t.Fatal("event ordering")
			}
		}
		tail, e := s.Events(ctx, 1, ev[0].Sequence)
		must(t, e, nil)
		if len(tail) != len(ev)-1 {
			t.Fatal("cursor mismatch")
		}
		_, e = s.Events(ctx, 1, uint64(len(ev))+1)
		must(t, e, c.ErrEventGap)
		_, e = s.Events(ctx, 2, 0)
		must(t, e, c.ErrStaleGeneration)
		ev[0].Kind = c.EventFailed
		again, e := s.Events(ctx, 1, 0)
		must(t, e, nil)
		if again[0].Kind != c.EventStarted {
			t.Fatal("event storage aliased")
		}
	})
	t.Run("peers-and-keys", func(t *testing.T) {
		b := makeBackend(t)
		t.Cleanup(func() { _ = b.Close(ctx) })
		if !b.Capabilities().Has(c.CapabilityPeers) {
			t.Skip("optional peer/key capabilities absent")
		}
		p := b.(c.PeerManager)
		must(t, b.Start(ctx, 1, c.CapabilityPeers), nil)
		id := c.PeerID("fixture-peer")
		must(t, p.PutPeer(ctx, 1, c.PeerSpec{ID: id}), nil)
		must(t, p.PutPeer(ctx, 2, c.PeerSpec{ID: id}), c.ErrStaleGeneration)
		if b.Capabilities().Has(c.CapabilityKeys) {
			k := b.(c.KeyManager)
			secret := [32]byte{42}
			must(t, k.WritePeerSecret(ctx, 1, id, secret), nil)
			got, e := k.ReadPeerSecret(ctx, 1, id)
			must(t, e, nil)
			if got != secret {
				t.Fatal("key actuation mismatch")
			}
			must(t, k.WritePeerSecret(ctx, 2, id, secret), c.ErrStaleGeneration)
		}
		must(t, p.RemovePeer(ctx, 1, id), nil)
		must(t, p.RemovePeer(ctx, 1, id), nil)
		if b.Capabilities().Has(c.CapabilityKeys) {
			_, e := b.(c.KeyManager).ReadPeerSecret(ctx, 1, id)
			must(t, e, c.ErrPeerNotFound)
		}

	})
	t.Run("opaque-packets", func(t *testing.T) {
		b := makeBackend(t)
		t.Cleanup(func() { _ = b.Close(ctx) })
		if !b.Capabilities().Has(c.CapabilityOpaquePackets) {
			t.Skip("optional packet capability absent")
		}
		p := b.(c.PacketTransport)
		must(t, b.Start(ctx, 1, c.CapabilityOpaquePackets), nil)
		must(t, p.SendEncrypted(ctx, 1, c.OpaquePacket{}), c.ErrInvalidPacket)
		must(t, p.SendEncrypted(ctx, 2, c.OpaquePacket{Bytes: []byte{1}}), c.ErrStaleGeneration)
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, e := p.ReceiveEncrypted(cancelled, 1)
		must(t, e, context.Canceled)
	})
}

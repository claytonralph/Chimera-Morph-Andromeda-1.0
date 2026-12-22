// SPDX-License-Identifier: Apache-2.0

package awgadapter

//lint:file-ignore SA1012 these tests pass nil contexts on purpose to prove they are rejected

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	c "chimera.dev/contracts"
	"chimera.dev/contracts/conformance"
)

func TestContractAWGInvalidProfile(t *testing.T) {
	ctx := context.Background()
	b := NewContractBackend(NewManager(nil), "invalid profile", "test")
	defer b.Close(ctx)
	if e := b.Start(ctx, 1, 0); !errors.Is(e, c.ErrBackendFailure) {
		t.Fatalf("error=%v", e)
	}
	h, e := b.Health(ctx, 1)
	if e != nil || h.State != c.StateFailed {
		t.Fatalf("health=%+v err=%v", h, e)
	}
	if e = b.Start(ctx, 1, 0); !errors.Is(e, c.ErrStaleGeneration) {
		t.Fatal(e)
	}
}

func TestContractAWGStickyCleanupFailure(t *testing.T) {
	ctx := context.Background()
	m := NewManager(nil)
	b := &ContractBackend{manager: m, connect: func() error { return m.recordCleanupFailure(errors.New("injected rollback failure")) }}
	for _, e := range []error{b.Start(ctx, 1, 0), b.Stop(ctx, 1), b.Start(ctx, 2, 0), b.Close(ctx), b.Close(ctx)} {
		if !errors.Is(e, c.ErrBackendFailure) {
			t.Fatalf("cleanup failure lost: %v", e)
		}
	}
}

func TestBackendAndApplicationRejectMissingContexts(t *testing.T) {
	m := NewManager(nil)
	b := NewContractBackend(m, "invalid profile", "memory")
	app := NewApplicationManager(NewManager(nil))
	for _, err := range []error{b.Start(nil, 1, 0), b.Stop(nil, 1), b.Close(nil), app.ConnectContext(nil, "", ""), app.Observe(nil, nil)} {
		if err == nil {
			t.Fatal("missing context admitted")
		}
	}
	if _, err := b.Health(nil, 1); err == nil {
		t.Fatal("missing health context admitted")
	}
	if _, err := b.Events(nil, 1, 0); err == nil {
		t.Fatal("missing event context admitted")
	}
	if b.generation != 0 || b.closed || app.owner.Snapshot().Generation != 0 {
		t.Fatal("invalid context changed lifecycle")
	}
	if err := b.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestContractAWGConformance(t *testing.T) {
	conformance.Run(t, func(t *testing.T) c.Backend {
		a, b := contractKeys(t)
		backend, _ := contractLab(t, contractConfig(t, a, b, 1, 2, labUDPPort(t), ""))
		return backend
	})
}

func TestContractAWGEncryptedExchange(t *testing.T) {
	ctx := context.Background()
	a, b := contractKeys(t)
	port := labUDPPort(t)
	other := labUDPPort(t)
	for other == port {
		other = labUDPPort(t)
	}
	server, st := contractLab(t, contractConfig(t, a, b, 1, 2, port, ""))
	client, ct := contractLab(t, contractConfig(t, b, a, 2, 1, other, labAddr(port)))
	for _, backend := range []*ContractBackend{server, client} {
		if e := backend.Start(ctx, 1, c.CapabilityEvents); e != nil {
			t.Fatal(e)
		}
	}
	transfer := func(from, to *loopbackPacketDevice, p []byte) {
		t.Helper()
		select {
		case from.outbound <- p:
		case <-time.After(10 * time.Second):
			t.Fatal("submit timeout")
		}
		select {
		case got := <-to.inbound:
			if !bytes.Equal(got, p) {
				t.Fatal("packet mismatch")
			}
		case <-time.After(12 * time.Second):
			t.Fatal("encrypted exchange timeout")
		}
	}
	transfer(*ct, *st, labPacket(2, 1, 84))
	transfer(*st, *ct, labPacket(1, 2, 84))
	for _, backend := range []*ContractBackend{server, client} {
		h, e := backend.Health(ctx, 1)
		if e != nil || h.State != c.StateAuthenticated || !h.CountersAvailable || h.LocalRXBytes == 0 || h.LocalTXBytes == 0 {
			t.Fatalf("health=%+v err=%v", h, e)
		}
		if e = backend.Stop(ctx, 1); e != nil {
			t.Fatal(e)
		}
	}
}

// A backend can report a failed admission while still owning native resources.
// The neutral contract must not permit another start on that owner.
func TestContractFailedAdmissionRetainsResourceUncertainty(t *testing.T) {
	ctx := context.Background()
	a, peer := contractKeys(t)
	cfg := contractConfig(t, a, peer, 1, 2, labUDPPort(t), "")
	m := NewManager(nil)
	t.Cleanup(func() { _ = m.Disconnect() })
	attempts := 0
	b := &ContractBackend{manager: m, connect: func() error {
		attempts++
		_, core, dev := labDevice(t, cfg)
		m.dev, m.core, m.iface, m.startedAt = dev, core, "lab-memory", time.Now()
		m.cleanup = func() error { return nil }
		return errors.New("fixture admission failed after resource acquisition")
	}}
	if err := b.Start(ctx, 1, c.CapabilityEvents); !errors.Is(err, c.ErrBackendFailure) {
		t.Fatal("incorrect failed admission result", err)
	}
	if b.stopErr == nil || !m.Status().CleanupUnconfirmed() {
		t.Fatal("resource uncertainty lost")
	}
	if err := b.Start(ctx, 2, 0); !errors.Is(err, c.ErrBackendFailure) || attempts != 1 {
		t.Fatal("replacement admitted after uncertain resource outcome", err)
	}
	if err := b.Close(ctx); !errors.Is(err, c.ErrBackendFailure) {
		t.Fatal("explicit cleanup erased historical uncertainty", err)
	}
	if m.Status().Active {
		t.Fatal("explicit close failed to retire the existing resource")
	}
}

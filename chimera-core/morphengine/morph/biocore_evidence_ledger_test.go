// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func v93Scope() V93Scope { var n V75NetworkID; n[0] = 1; return V93Scope{Network: n, Epoch: 7} }
func v93TestHub(t *testing.T) (*V93Hub, *time.Time) {
	t.Helper()
	now := time.Unix(2_000_000, 0)
	h, err := newV93Hub(v93Scope(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return h, &now
}
func v93Input(s V93Signal, n uint64) V93Input {
	return V93Input{Scope: v93Scope(), Sequence: n, Signal: s, Value: 42}
}

func TestV93ProvenanceAssignedNotClaimed(t *testing.T) {
	h, _ := v93TestHub(t)
	if err := h.ObserveLocal(V93Socket, v93Input(V93SizeError, 1)); err != nil {
		t.Fatal(err)
	}
	if err := h.ObserveLocal(V93Guard, v93Input(V93SafetyTrip, 1)); err != nil {
		t.Fatal(err)
	}
	if err := h.ObserveNetworkHint(v93Input(V93NetworkSizeHint, 1)); err != nil {
		t.Fatal(err)
	}
	snap, _ := h.Snapshot()
	if len(snap.Observations) != 3 {
		t.Fatal(snap)
	}
	if snap.Observations[0].Provenance != V93KernelLocal || snap.Observations[1].Provenance != V93LocalMonitor || snap.Observations[2].Provenance != V93UntrustedNetwork {
		t.Fatal(snap.Observations)
	}
	if snap.Observations[0].Confidence != V93Medium || snap.Observations[2].Confidence != V93Low {
		t.Fatal("untrusted origin promoted")
	}
	if err := h.ObserveLocal(V93NetworkHint, v93Input(V93NetworkSizeHint, 2)); !errors.Is(err, ErrV93Invalid) {
		t.Fatal(err)
	}
	if err := h.ObserveNetworkHint(v93Input(V93SafetyTrip, 2)); !errors.Is(err, ErrV93Invalid) {
		t.Fatal(err)
	}
}
func TestV93SequenceSurvivesRingWrapAndExpiry(t *testing.T) {
	h, clock := v93TestHub(t)
	for n := uint64(1); n <= V93Capacity+20; n++ {
		if err := h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, n)); err != nil {
			t.Fatal(n, err)
		}
	}
	snap, _ := h.Snapshot()
	if len(snap.Observations) != V93Capacity || snap.Observations[0].Sequence != 21 {
		t.Fatal("ring eviction failed")
	}
	if err := h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 1)); !errors.Is(err, ErrV93Replay) {
		t.Fatal("old event replayed", err)
	}
	*clock = clock.Add(V93Freshness + time.Second)
	snap, _ = h.Snapshot()
	if len(snap.Observations) != 0 {
		t.Fatal("stale evidence survived")
	}
	if err := h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 50)); !errors.Is(err, ErrV93Replay) {
		t.Fatal("expired replayed", err)
	}
	if err := h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 149)); err != nil {
		t.Fatal(err)
	}
}
func TestV93UntrustedStormBounded(t *testing.T) {
	h, _ := v93TestHub(t)
	for n := uint64(1); n <= 1000; n++ {
		_ = h.ObserveNetworkHint(v93Input(V93NetworkSizeHint, n))
	}
	snap, _ := h.Snapshot()
	if len(snap.Observations) != V93MaxNetworkHintsPerWindow || snap.DroppedUntrusted != 1000-V93MaxNetworkHintsPerWindow {
		t.Fatal(snap)
	}
	if err := h.ObserveLocal(V93Guard, v93Input(V93SafetyTrip, 1)); err != nil {
		t.Fatal(err)
	}
	snap, _ = h.Snapshot()
	if snap.Observations[len(snap.Observations)-1].Sensor != V93Guard {
		t.Fatal("storm displaced local evidence")
	}
}
func TestV93WrongScopeAndInvalidSignalCannotPoisonSequence(t *testing.T) {
	h, _ := v93TestHub(t)
	in := v93Input(V93SendFailed, 1)
	in.Scope.Epoch++
	if err := h.ObserveLocal(V93Socket, in); !errors.Is(err, ErrV93Invalid) {
		t.Fatal(err)
	}
	in = v93Input(V93NetworkSizeHint, 90)
	if err := h.ObserveLocal(V93Socket, in); !errors.Is(err, ErrV93Invalid) {
		t.Fatal(err)
	}
	if err := h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 1)); err != nil {
		t.Fatal(err)
	}
	if err := h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 1)); !errors.Is(err, ErrV93Replay) {
		t.Fatal(err)
	}
}
func TestV93ClockRewindFailClosed(t *testing.T) {
	h, clock := v93TestHub(t)
	if err := h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 1)); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(-time.Second)
	if _, err := h.Snapshot(); !errors.Is(err, ErrV93Clock) {
		t.Fatal(err)
	}
	if err := h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 2)); !errors.Is(err, ErrV93Clock) {
		t.Fatal(err)
	}
}
func TestV93SnapshotsAreCopies(t *testing.T) {
	h, _ := v93TestHub(t)
	_ = h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, 1))
	a, _ := h.Snapshot()
	a.Observations[0].Value = 999
	b, _ := h.Snapshot()
	if b.Observations[0].Value != 42 {
		t.Fatal("mutable read-only snapshot")
	}
}
func TestV93ConcurrentReadWriteRace(t *testing.T) {
	h, err := NewV93Hub(v93Scope())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for id := 0; id < 8; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				for i := 0; i < 1000; i++ {
					_, _ = h.Snapshot()
				}
			} else {
				for i := uint64(1); i <= 1000; i++ {
					_ = h.ObserveLocal(V93Socket, v93Input(V93SendAccepted, i))
				}
			}
		}(id)
	}
	wg.Wait()
	snap, err := h.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Observations) > V93Capacity {
		t.Fatal("unbounded ledger")
	}
}
func FuzzV93Ingress(f *testing.F) {
	f.Add(uint8(1), uint8(1), uint64(1))
	f.Add(uint8(7), uint8(8), uint64(0))
	f.Fuzz(func(t *testing.T, source, signal uint8, seq uint64) {
		h, _ := NewV93Hub(v93Scope())
		in := v93Input(V93Signal(signal), seq)
		if V93Sensor(source) == V93NetworkHint {
			_ = h.ObserveNetworkHint(in)
		} else {
			_ = h.ObserveLocal(V93Sensor(source), in)
		}
		snap, err := h.Snapshot()
		if err != nil || len(snap.Observations) > 1 {
			t.Fatal("unsafe observation", err)
		}
		for _, v := range snap.Observations {
			if v.Provenance == V93AuthenticatedPeer {
				t.Fatal("unverified peer trust")
			}
		}
	})
}

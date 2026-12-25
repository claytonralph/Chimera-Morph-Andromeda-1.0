// SPDX-License-Identifier: Apache-2.0

package recovery

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type recoveryFakeDevice struct {
	gen      atomic.Uint64
	calls    atomic.Int32
	failures atomic.Int32
	closed   chan struct{}
}

func (d *recoveryFakeDevice) Generation() uint64    { return d.gen.Load() }
func (d *recoveryFakeDevice) Done() <-chan struct{} { return d.closed }
func (d *recoveryFakeDevice) Recover(g uint64) (uint64, bool, error) {
	if !d.gen.CompareAndSwap(g, g+1) {
		return d.gen.Load(), false, nil
	}
	d.calls.Add(1)
	if d.failures.Add(-1) >= 0 {
		return g + 1, true, errors.New("injected bind failure")
	}
	return g + 1, true, nil
}
func TestReceiveRecoveryGenerationAndRetry(t *testing.T) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	d.failures.Store(2)
	r := New(d, t.Logf, nil)
	r.minGap = time.Millisecond
	r.OnStopped(0, "v4", errors.New("injected stop"))
	if d.calls.Load() != 3 || r.State() != ReboundUnverified {
		t.Fatalf("calls=%d state=%d", d.calls.Load(), r.State())
	}
	r.OnStopped(0, "v6", errors.New("stale stop"))
	if d.calls.Load() != 3 {
		t.Fatal("stale notification rebound current sockets")
	}
	r.OnStopped(3, "v4", errors.New("new stop in cooldown"))
	if d.calls.Load() != 4 {
		t.Fatal("new generation stop lost")
	}
}
func TestReceiveRecoveryBounded(t *testing.T) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	d.failures.Store(100)
	r := New(d, t.Logf, nil)
	r.minGap = time.Millisecond
	r.OnStopped(0, "v4", errors.New("injected stop"))
	if d.calls.Load() != 5 || r.State() != Exhausted {
		t.Fatalf("calls=%d state=%d", d.calls.Load(), r.State())
	}
	r.OnStopped(d.gen.Load(), "v6", errors.New("another stop"))
	if d.calls.Load() != 5 {
		t.Fatal("exhausted budget restarted")
	}
}

func TestClosedDeviceDoesNotRecover(t *testing.T) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	close(d.closed)
	r := New(d, t.Logf, nil)
	r.OnStopped(0, "v4", errors.New("closed"))
	if d.calls.Load() != 0 || r.State() != 0 {
		t.Fatal("closed device recovered")
	}
}
func TestRebindDoesNotProveDelivery(t *testing.T) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	var packets atomic.Uint64
	packets.Store(42)
	r := New(d, t.Logf, packets.Load)
	r.OnStopped(0, "v4", errors.New("stop"))
	if r.State() != ReboundUnverified || r.InboundBaseline() != 42 {
		t.Fatal("invalid recovery evidence")
	}
}

func TestTransitionHistoryRetention(t *testing.T) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	r := New(d, t.Logf, nil)
	r.minGap = 0
	r.max = 100
	for i := 0; i < 33; i++ {
		r.OnStopped(d.Generation(), "v4", errors.New("test"))
	}
	if _, _, ok := r.Transitions(0); ok {
		t.Fatal("overwritten history accepted")
	}
	states, cursor, ok := r.Transitions(2)
	if !ok || cursor != 66 || len(states) != 64 {
		t.Fatal(cursor, len(states), ok)
	}
	for i, s := range states {
		want := Recovering
		if i%2 == 1 {
			want = ReboundUnverified
		}
		if s != want {
			t.Fatal(i, s)
		}
	}
	if _, _, ok := r.Transitions(cursor + 1); ok {
		t.Fatal("future cursor accepted")
	}
	states, _, ok = r.Transitions(cursor)
	if !ok || len(states) != 0 {
		t.Fatal("unexpected duplicate transitions")
	}
}

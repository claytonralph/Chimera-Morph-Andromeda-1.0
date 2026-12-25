// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package recovery

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type titanDevice struct {
	recoveryFakeDevice
	after func()
}

func (d *titanDevice) Recover(g uint64) (uint64, bool, error) {
	next, applied, err := d.recoveryFakeDevice.Recover(g)
	if d.after != nil {
		d.after()
	}
	return next, applied, err
}

func TestTitanInvalidatedRebind(t *testing.T) {
	for _, mode := range []string{"closed", "superseded", "closed_during_sample", "superseded_during_sample"} {
		t.Run(mode, func(t *testing.T) {
			d := &titanDevice{recoveryFakeDevice: recoveryFakeDevice{closed: make(chan struct{})}}
			invalidate := func() {
				if mode == "closed" || mode == "closed_during_sample" {
					close(d.closed)
				} else {
					d.gen.Add(1)
				}
			}
			if mode == "closed" || mode == "superseded" {
				d.after = invalidate
			}
			r := New(d, t.Logf, func() uint64 {
				if mode == "closed_during_sample" || mode == "superseded_during_sample" {
					invalidate()
				}
				return 77
			})
			r.OnStopped(0, "v4", errors.New("fixture stop"))
			if r.State() != 0 || r.InboundBaseline() != 0 {
				t.Fatalf("invalidated rebind published: state=%d baseline=%d", r.State(), r.InboundBaseline())
			}
			if d.calls.Load() != 1 {
				t.Fatal("wrong attempt count")
			}
		})
	}
}

func TestTitanConcurrentDuplicateStops(t *testing.T) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	r := New(d, func(string, ...any) {}, nil)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.OnStopped(0, "fixture", nil) }()
	}
	wg.Wait()
	if d.calls.Load() != 1 || r.State() != ReboundUnverified {
		t.Fatalf("calls=%d state=%d", d.calls.Load(), r.State())
	}
}

func TestTitanCancelDuringCooldown(t *testing.T) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	d.failures.Store(100)
	r := New(d, func(string, ...any) {}, nil)
	r.minGap = time.Hour
	done := make(chan struct{})
	go func() { defer close(done); r.OnStopped(0, "fixture", nil) }()
	deadline := time.Now().Add(time.Second)
	for d.calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(d.closed)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancel did not return")
	}
	if d.calls.Load() != 1 || r.State() != 0 {
		t.Fatalf("calls=%d state=%d", d.calls.Load(), r.State())
	}
}

func TestTitanBudgetExpiry(t *testing.T) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	r := New(d, func(string, ...any) {}, nil)
	for i := 0; i < 5; i++ {
		r.attempts = append(r.attempts, time.Now().Add(-2*r.window))
	}
	r.OnStopped(0, "fixture", nil)
	if d.calls.Load() != 1 || len(r.attempts) != 1 || r.State() != ReboundUnverified {
		t.Fatalf("expired budget not pruned: calls=%d attempts=%d state=%d", d.calls.Load(), len(r.attempts), r.State())
	}
}

func BenchmarkTitanStaleStop(b *testing.B) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	d.gen.Store(1)
	r := New(d, func(string, ...any) {}, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.OnStopped(0, "fixture", nil)
	}
}
func BenchmarkTitanSuccessfulRebind(b *testing.B) {
	d := &recoveryFakeDevice{closed: make(chan struct{})}
	var count atomic.Uint64
	r := New(d, func(string, ...any) {}, count.Load)
	r.window = 0
	r.minGap = 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.OnStopped(uint64(i), "fixture", nil)
	}
}

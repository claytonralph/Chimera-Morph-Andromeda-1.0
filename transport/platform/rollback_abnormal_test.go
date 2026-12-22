// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCleanupAbnormalCompletionRemainsUnconfirmed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		abort func()
	}{
		{"panic", func() { panic("fixture") }},
		{"goexit", runtime.Goexit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			cleanup := onceCleanup(func() error { calls.Add(1); tc.abort(); return nil })
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = recover() }()
				_ = cleanup()
			}()
			<-done
			var wg sync.WaitGroup
			for i := 0; i < 16; i++ {
				wg.Go(func() {
					if cleanup() == nil {
						t.Error("unconfirmed cleanup reported success")
					}
				})
			}
			wg.Wait()
			if calls.Load() != 1 {
				t.Fatal("cleanup replayed", calls.Load())
			}
		})
	}
}

func TestCleanupPreservesNormalOutcome(t *testing.T) {
	failure := errors.New("fixture cleanup failure")
	for _, expected := range []error{nil, failure} {
		calls := 0
		cleanup := onceCleanup(func() error { calls++; return expected })
		for i := 0; i < 3; i++ {
			if err := cleanup(); err != expected {
				t.Fatal("outcome changed", err)
			}
		}
		if calls != 1 {
			t.Fatal("cleanup replayed", calls)
		}
	}
}

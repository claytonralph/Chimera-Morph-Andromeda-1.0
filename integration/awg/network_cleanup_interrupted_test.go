// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	c "chimera.dev/contracts"
	"runtime"
	"sync/atomic"
	"testing"
)

func TestManagerNetworkCleanupInterrupted(t *testing.T) {
	for _, tc := range []struct {
		name      string
		interrupt func()
	}{
		{"panic", func() { panic("fixture") }}, {"goexit", runtime.Goexit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			cleanup, err := applyNetworkPlanWith(networkExecutorFunc(func(c.NetworkPlan) (func() error, error) {
				return func() error { calls.Add(1); tc.interrupt(); return nil }, nil
			}), c.NetworkPlan{})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); defer func() { _ = recover() }(); _ = cleanup() }()
			<-done
			for i := 0; i < 3; i++ {
				func() {
					defer func() {
						if recover() != nil {
							t.Error("cleanup re-panicked instead of reporting unconfirmed state")
						}
					}()
					if cleanup() == nil {
						t.Error("unconfirmed cleanup reported success")
					}
				}()
			}
			if calls.Load() != 1 {
				t.Fatal("cleanup replayed", calls.Load())
			}
		})
	}
}

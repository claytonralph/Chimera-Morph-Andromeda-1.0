// SPDX-License-Identifier: Apache-2.0

package sessionlifecycle

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCheckLive(t *testing.T) {
	if err := CheckLive(nil); !errors.Is(err, ErrMissingSignal) {
		t.Fatal(err)
	}
	done := make(chan struct{})
	if err := CheckLive(done); err != nil {
		t.Fatal(err)
	}
	close(done)
	if err := CheckLive(done); !errors.Is(err, ErrSessionEnded) {
		t.Fatal(err)
	}
}

func TestWaitForEnd(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		backend, runtime, cancel, deadline bool
		wantBackend, wantRuntime           bool
	}{
		{"normal stop", false, false, true, false, false, false},
		{"backend ended", true, false, false, false, true, false},
		{"runtime ended", false, true, false, false, false, true},
		{"simultaneous backend and cancel", true, false, true, false, true, false},
		{"simultaneous runtime and cancel", false, true, true, false, false, true},
		{"both components and cancel", true, true, true, false, true, true},
		{"deadline", false, false, false, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 32; i++ {
				ctx, cancel := context.WithCancel(context.Background())
				if tc.deadline {
					cancel()
					ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				}
				backend, runtime := make(chan struct{}), make(chan struct{})
				if tc.backend {
					close(backend)
				}
				if tc.runtime {
					close(runtime)
				}
				if tc.cancel {
					cancel()
				}
				err := WaitForEnd(ctx, backend, runtime)
				cancel()
				if errors.Is(err, ErrBackendEnded) != tc.wantBackend || errors.Is(err, ErrRuntimeEnded) != tc.wantRuntime ||
					errors.Is(err, context.DeadlineExceeded) != tc.deadline {
					t.Fatal("termination evidence lost", err)
				}
				if !tc.wantBackend && !tc.wantRuntime && !tc.deadline && err != nil {
					t.Fatal("normal cancellation misclassified", err)
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := WaitForEnd(ctx, make(chan struct{}), nil); err != nil {
		t.Fatal(err)
	}
	if err := WaitForEnd(ctx, nil, nil); !errors.Is(err, ErrMissingSignal) {
		t.Fatal(err)
	}
}

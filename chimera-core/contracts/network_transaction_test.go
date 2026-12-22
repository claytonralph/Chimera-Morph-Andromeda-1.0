// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package contracts

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

type transactionExecutor func(NetworkPlan) (func() error, error)

func (f transactionExecutor) ConfigureNetwork(p NetworkPlan) (func() error, error) { return f(p) }

func TestNetworkTransactionOwnership(t *testing.T) {
	setup, undo := errors.New("fixture setup"), errors.New("fixture rollback")
	for _, tc := range []struct {
		name         string
		setup, undo  error
		owner        bool
		wantRollback bool
	}{
		{"success", nil, nil, true, false}, {"setup-only", setup, nil, false, false}, {"partial compensated", setup, nil, true, false}, {"partial uncertain", setup, undo, true, true}, {"missing owner", nil, nil, false, true}, {"cleanup failure", nil, undo, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			executor := transactionExecutor(func(p NetworkPlan) (func() error, error) {
				if p.Interface != "fixture" {
					t.Fatal(p)
				}
				if !tc.owner {
					return nil, tc.setup
				}
				return func() error { calls.Add(1); return tc.undo }, tc.setup
			})
			cleanup, err := ApplyNetworkPlan(executor, NetworkPlan{Interface: "fixture"})
			if tc.setup != nil || !tc.owner {
				if cleanup != nil || err == nil || (tc.setup != nil && !errors.Is(err, tc.setup)) || (NetworkCompensationFailures(err) != nil) != tc.wantRollback || (tc.undo != nil && !errors.Is(err, tc.undo)) {
					t.Fatal(err)
				}
				if tc.owner && calls.Load() != 1 || !tc.owner && calls.Load() != 0 {
					t.Fatal(calls.Load())
				}
				return
			}
			if err != nil || cleanup == nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for i := 0; i < 16; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if cleanup() != tc.undo {
						t.Error("cleanup outcome lost")
					}
				}()
			}
			wg.Wait()
			if calls.Load() != 1 {
				t.Fatal(calls.Load())
			}
		})
	}
	if cleanup, err := ApplyNetworkPlan(nil, NetworkPlan{}); cleanup != nil || err == nil {
		t.Fatal(err)
	}
}

func TestNetworkTransactionInterruption(t *testing.T) {
	for _, tc := range []struct {
		name  string
		abort func()
	}{{"panic", func() { panic("fixture") }}, {"goexit", runtime.Goexit}} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			cleanup := OnceNetworkCleanup(func() error { calls.Add(1); tc.abort(); return nil })
			done := make(chan struct{})
			go func() { defer close(done); defer func() { _ = recover() }(); _ = cleanup() }()
			<-done
			first := cleanup()
			if first == nil {
				t.Fatal("interrupted cleanup reported success")
			}
			var wg sync.WaitGroup
			for i := 0; i < 16; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if cleanup() != first {
						t.Error("uncertainty lost")
					}
				}()
			}
			wg.Wait()
			if calls.Load() != 1 {
				t.Fatal(calls.Load())
			}
		})
	}
}

func TestNetworkTransactionJoinedCompensation(t *testing.T) {
	setup, first, second := errors.New("setup"), errors.New("first"), errors.New("second")
	err := errors.Join(NetworkSetupFailure(setup, first), fmt.Errorf("wrapped: %w", NetworkSetupFailure(setup, second)), setup)
	got := NetworkCompensationFailures(err)
	if !errors.Is(got, first) || !errors.Is(got, second) || errors.Is(got, setup) || NetworkCompensationFailures(setup) != nil {
		t.Fatal(got)
	}
}

func TestNetworkTransactionReadback(t *testing.T) {
	setup, read, undo := errors.New("setup"), errors.New("readback"), errors.New("rollback")
	for _, tc := range []struct {
		name               string
		setup, read, undo  error
		owner, observer    bool
		success, uncertain bool
	}{
		{"confirmed", nil, nil, nil, true, true, true, false},
		{"mismatch", nil, read, nil, true, true, false, false},
		{"mismatch with rollback failure", nil, read, undo, true, true, false, true},
		{"missing observer", nil, nil, nil, true, false, false, false},
		{"missing owner", nil, nil, nil, false, true, false, true},
		{"failed setup with partial ownership", setup, nil, nil, true, true, false, false},
		{"failed setup with partial uncertain ownership", setup, nil, undo, true, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads, undos := 0, 0
			var cleanup func() error
			if tc.owner {
				cleanup = func() error { undos++; return tc.undo }
			}
			var confirm func() error
			if tc.observer {
				confirm = func() error { reads++; return tc.read }
			}
			result, err := ConfirmNetworkSetup(cleanup, tc.setup, confirm)
			if tc.success {
				if err != nil || result == nil || undos != 0 || reads != 1 {
					t.Fatal(err, reads, undos)
				}
				first, second := result(), result() // second call must be a no-op
				if first != nil || second != nil || undos != 1 {
					t.Fatal(undos)
				}
				return
			}
			if err == nil || result != nil || (NetworkCompensationFailures(err) != nil) != tc.uncertain {
				t.Fatal(err)
			}
			if tc.setup != nil && !errors.Is(err, tc.setup) || tc.setup == nil && !errors.Is(err, ErrNetworkPlanReadback) || tc.read != nil && !errors.Is(err, tc.read) || tc.undo != nil && !errors.Is(err, tc.undo) {
				t.Fatal(err)
			}
			if (tc.owner && undos != 1) || (!tc.owner && undos != 0) {
				t.Fatal(undos)
			}
			if tc.setup == nil && tc.owner && tc.observer {
				if reads != 1 {
					t.Fatal(reads)
				}
			} else if reads != 0 {
				t.Fatal("readback after rejected setup", reads)
			}
		})
	}
}

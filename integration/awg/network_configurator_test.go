// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	c "chimera.dev/contracts"
	"chimera.dev/platform"
)

type networkExecutorFunc func(c.NetworkPlan) (func() error, error)

func (f networkExecutorFunc) ConfigureNetwork(p c.NetworkPlan) (func() error, error) { return f(p) }

func TestManagerNetworkCleanupOwnershipCompoundRollback(t *testing.T) {
	setup := errors.New("fixture setup failed")
	first := errors.New("fixture first compensation failed")
	second := errors.New("fixture second compensation failed")
	m := NewManager(nil)
	// Joined results can contain more than one rollback failure, including
	// a failure wrapped by the existing platform adapter.
	result := errors.Join(
		platform.SetupFailure(setup, first),
		fmt.Errorf("fixture wrapped result: %w", platform.SetupFailure(setup, second)),
	)
	got := m.recordNetworkSetupFailure(result)
	if !errors.Is(got, setup) || !errors.Is(got, first) || !errors.Is(got, second) {
		t.Fatal("incomplete setup result", got)
	}
	for _, got := range []error{m.cleanupErr, m.Disconnect(), m.Connect("invalid", "")} {
		if !errors.Is(got, first) || !errors.Is(got, second) || errors.Is(got, setup) {
			t.Fatal("sticky compensation evidence incomplete", got)
		}
	}
	if m.Status().ConnectionState != "cleanup_failed" {
		t.Fatal("compound failure reported as clean")
	}
}

func TestManagerNetworkCleanupOwnershipSetupOnlyNotSticky(t *testing.T) {
	m := NewManager(nil)
	setup := errors.New("fixture setup failed")
	got := m.recordNetworkSetupFailure(errors.Join(setup, fmt.Errorf("wrapped: %w", setup)))
	if !errors.Is(got, setup) || m.cleanupErr != nil {
		t.Fatal("setup-only failure misclassified", got)
	}
}

func TestManagerUsesExplicitNetworkExecutorWithoutFallback(t *testing.T) {
	if _, err := NewManagerWithNetworkConfigurator(nil, nil); err == nil {
		t.Fatal("nil executor accepted")
	}
	plan := c.NetworkPlan{Interface: "chimera-test", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}
	calls := 0
	restore := 0
	m, err := NewManagerWithNetworkConfigurator(nil, networkExecutorFunc(func(p c.NetworkPlan) (func() error, error) {
		calls++
		if p.Interface != plan.Interface || p.MTU != 1420 || p.Addresses[0] != plan.Addresses[0] {
			t.Fatal(p)
		}
		return func() error { restore++; return nil }, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	cleanup, err := m.applyNetworkPlan(plan)
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	if err = cleanup(); err != nil || restore != 1 {
		t.Fatal(err, restore)
	}
}

func TestManagerExplicitNetworkExecutorUncertainCleanupLatches(t *testing.T) {
	denied := errors.New("denied")
	undo := errors.New("rollback failure")
	for _, fixture := range []networkExecutorFunc{
		func(c.NetworkPlan) (func() error, error) { return nil, platform.SetupFailure(denied, undo) },
		func(c.NetworkPlan) (func() error, error) { return func() error { return undo }, denied },
		func(c.NetworkPlan) (func() error, error) { return nil, nil },
	} {
		m, err := NewManagerWithNetworkConfigurator(nil, fixture)
		if err != nil {
			t.Fatal(err)
		}
		cleanup, err := m.applyNetworkPlan(c.NetworkPlan{})
		if cleanup != nil || err == nil {
			t.Fatal(err)
		}
		_ = m.recordNetworkSetupFailure(err)
		if m.cleanupErr == nil {
			t.Fatal("unconfirmed state was not latched")
		}
		if err = m.Connect("", ""); err != m.cleanupErr {
			t.Fatal("connect did not refuse sticky state", err)
		}
	}
}

func TestManagerNetworkCleanupOwnershipOnce(t *testing.T) {
	failure := errors.New("fixture cleanup uncertain")
	for _, expected := range []error{nil, failure} {
		var calls atomic.Int32
		m, err := NewManagerWithNetworkConfigurator(nil, networkExecutorFunc(func(c.NetworkPlan) (func() error, error) {
			return func() error {
				calls.Add(1)
				return expected
			}, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		cleanup, err := m.applyNetworkPlan(c.NetworkPlan{})
		if err != nil || cleanup == nil {
			t.Fatal("cleanup ownership missing", err)
		}
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Go(func() {
				if got := cleanup(); got != expected {
					t.Error("original cleanup result lost", got)
				}
			})
		}
		wg.Wait()
		if calls.Load() != 1 {
			t.Fatal("cleanup operation replayed", calls.Load())
		}
		if err := cleanup(); err != expected || calls.Load() != 1 {
			t.Fatal("retired cleanup ownership changed", err)
		}
	}
}

func TestManagerNetworkCleanupOwnershipSeparateLifetimes(t *testing.T) {
	var issued, retired int
	m, err := NewManagerWithNetworkConfigurator(nil, networkExecutorFunc(func(c.NetworkPlan) (func() error, error) {
		issued++
		return func() error { retired++; return nil }, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	first, err := m.applyNetworkPlan(c.NetworkPlan{})
	if err != nil {
		t.Fatal(err)
	}
	if err := first(); err != nil {
		t.Fatal(err)
	}
	second, err := m.applyNetworkPlan(c.NetworkPlan{})
	if err != nil {
		t.Fatal(err)
	}
	if err := first(); err != nil || retired != 1 {
		t.Fatal("retired callback replayed during new lifetime", err)
	}
	if err := second(); err != nil || issued != 2 || retired != 2 {
		t.Fatal("independent lifetime cleanup lost", err)
	}
}

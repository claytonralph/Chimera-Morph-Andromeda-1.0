// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package awgadapter

import (
	c "chimera.dev/contracts"
	"chimera.dev/platform"
	"testing"
)

func TestWindowsNativeNetworkRequiresOwnedTunnel(t *testing.T) {
	if executor, err := bindOwnedNativeNetwork(platform.Configurator{}, nil, "Chimera"); executor != nil || err == nil {
		t.Fatal("native executor admitted without owned tunnel")
	}
	calls := 0
	explicit := networkExecutorFunc(func(c.NetworkPlan) (func() error, error) { calls++; return func() error { return nil }, nil })
	executor, err := bindOwnedNativeNetwork(explicit, nil, "Chimera")
	if err != nil {
		t.Fatal(err)
	}
	cleanup, err := applyNetworkPlanWith(executor, c.NetworkPlan{})
	if err != nil || calls != 1 || cleanup == nil {
		t.Fatal(err, calls)
	}
}

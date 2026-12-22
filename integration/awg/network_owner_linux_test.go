// SPDX-License-Identifier: Apache-2.0

//go:build linux

package awgadapter

import (
	"testing"

	c "chimera.dev/contracts"
	"chimera.dev/platform"
)

type batch56ExplicitNetwork struct{}

func (*batch56ExplicitNetwork) ConfigureNetwork(c.NetworkPlan) (func() error, error) {
	return func() error { return nil }, nil
}

func TestBatch56LinuxNetworkOwnerBinding(t *testing.T) {
	// The fake backend has no live native TUN descriptor. It must not be
	// accepted by the default executor, but a trusted explicit host owner
	// retains its existing independent network contract.
	tun := &fakeTUN{}
	if n, err := bindOwnedNativeNetwork(platform.Configurator{}, tun, "chimera0"); n != nil || err == nil {
		t.Fatal("default executor accepted missing descriptor", err)
	}
	custom := &batch56ExplicitNetwork{}
	if n, err := bindOwnedNativeNetwork(custom, tun, "chimera0"); err != nil || n != custom {
		t.Fatal("explicit owner replaced", err)
	}
}

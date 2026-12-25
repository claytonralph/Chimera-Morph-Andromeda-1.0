// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"os"
	"testing"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

func TestBatch56TunnelOwnerRejectsNonTUN(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "not-tun")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, fd := range []*os.File{nil, f} {
		owner, err := NewLinuxTunnelNetwork("chimera0", fd)
		if owner != nil || !errors.Is(err, errLinuxInterfaceIdentity) {
			t.Fatalf("non-TUN admitted: %v %v", owner, err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := liveLinuxTUNName(f); !errors.Is(err, errLinuxInterfaceIdentity) {
		t.Fatal(err)
	}
}

func TestBatch56TunnelOwnerGuardsAcquiredIdentity(t *testing.T) {
	original := linuxInterfaceIdentity{namespaceDevice: 1, namespaceInode: 2, index: 3, name: "chimera0"}
	for _, change := range []string{"renamed descriptor", "closed descriptor", "replacement index", "replacement namespace"} {
		t.Run(change, func(t *testing.T) {
			id, name := original, original.name
			var fdErr error
			owner, err := newLinuxTunnelNetwork(name, func() (string, error) { return name, fdErr }, func(string) (linuxInterfaceIdentity, error) { return id, nil })
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			runner, err := guardLinuxInterfaceFrom(owner.identity, owner.observe, func(...string) (string, error) { calls++; return "", nil })
			if err != nil {
				t.Fatal(err)
			}
			if _, err := runner("fixture"); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "renamed descriptor":
				name = "foreign0"
			case "closed descriptor":
				fdErr = errors.New("closed")
			case "replacement index":
				id.index++
			case "replacement namespace":
				id.namespaceInode++
			}
			if _, err := runner("fixture"); !errors.Is(err, errLinuxInterfaceIdentity) || calls != 1 {
				t.Fatal(err, calls)
			}
			id, name, fdErr = original, original.name, nil
			// Even a new executor cannot revive the retired acquisition.
			if newRunner, err := guardLinuxInterfaceFrom(owner.identity, owner.observe, func(...string) (string, error) { calls++; return "", nil }); newRunner != nil || !errors.Is(err, errLinuxInterfaceIdentity) || calls != 1 {
				t.Fatal(err, calls)
			}
		})
	}
}

func TestBatch56ReplacementBeforeConfiguration(t *testing.T) {
	id := linuxInterfaceIdentity{namespaceDevice: 1, namespaceInode: 2, index: 3, name: "chimera0"}
	owner, err := newLinuxTunnelNetwork(id.name, func() (string, error) { return id.name, nil }, func(string) (linuxInterfaceIdentity, error) { return id, nil })
	if err != nil {
		t.Fatal(err)
	}
	id.index++
	if runner, err := guardLinuxInterfaceFrom(owner.identity, owner.observe, func(...string) (string, error) { t.Fatal("replacement reached executor"); return "", nil }); runner != nil || !errors.Is(err, errLinuxInterfaceIdentity) {
		t.Fatal(err)
	}
	if cleanup, err := owner.ConfigureNetwork(c.NetworkPlan{Interface: "foreign0", MTU: 1420}); cleanup != nil || err == nil {
		t.Fatal("foreign plan admitted", err)
	}
}

func TestBatch56DescriptorChangesDuringObservation(t *testing.T) {
	id := linuxInterfaceIdentity{namespaceDevice: 1, namespaceInode: 2, index: 3, name: "chimera0"}
	name := id.name
	owner, err := newLinuxTunnelNetwork(name, func() (string, error) { return name, nil }, func(string) (linuxInterfaceIdentity, error) { name = "foreign0"; return id, nil })
	if owner != nil || !errors.Is(err, errLinuxInterfaceIdentity) {
		t.Fatal(owner, err)
	}
}

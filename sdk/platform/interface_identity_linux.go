// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
)

var errLinuxInterfaceIdentity = errors.New("owned Linux interface identity unavailable or changed")

type linuxInterfaceIdentity struct {
	namespaceDevice uint64
	namespaceInode  uint64
	index           int
	name            string
}

// Observe the network namespace and the named interface without modifying
// native resources. Interface indices can be reused, and observation plus
// command execution is not an atomic kernel lease.
func observeLinuxInterface(name string) (linuxInterfaceIdentity, error) {
	before, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return linuxInterfaceIdentity{}, errLinuxInterfaceIdentity
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface == nil || iface.Index <= 0 || iface.Name != name || iface.Flags&net.FlagLoopback != 0 {
		return linuxInterfaceIdentity{}, errLinuxInterfaceIdentity
	}
	after, err := os.Stat("/proc/self/ns/net")
	if err != nil || !os.SameFile(before, after) {
		return linuxInterfaceIdentity{}, errLinuxInterfaceIdentity
	}
	stat, ok := before.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || stat.Ino == 0 {
		return linuxInterfaceIdentity{}, errLinuxInterfaceIdentity
	}
	return linuxInterfaceIdentity{namespaceDevice: uint64(stat.Dev), namespaceInode: stat.Ino, index: iface.Index, name: iface.Name}, nil
}

// Keep the identity captured at resource acquisition, rather than accepting
// a new identity when the native command executor starts.
func guardLinuxInterfaceFrom(original linuxInterfaceIdentity, observe func(string) (linuxInterfaceIdentity, error), run LinuxIPRunner) (LinuxIPRunner, error) {
	name := original.name
	if !gatewayInterfaceName(name) || name == "lo" || original.index <= 0 || original.namespaceInode == 0 || observe == nil || run == nil {
		return nil, errLinuxInterfaceIdentity
	}
	current, err := observe(name)
	if err != nil || current != original {
		return nil, errLinuxInterfaceIdentity
	}
	var mu sync.Mutex
	retired := false
	check := func() bool {
		if retired {
			return false
		}
		current, err := observe(name)
		if err != nil || current != original {
			retired = true
			return false
		}
		return true
	}
	return func(args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if !check() {
			return "", errLinuxInterfaceIdentity
		}
		out, err := run(args...)
		if !check() {
			return "", errors.Join(err, errLinuxInterfaceIdentity)
		}
		return out, err
	}, nil
}

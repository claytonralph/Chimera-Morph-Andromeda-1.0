// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
)

// NewIPv4GatewayPrerequisiteObserver samples an already running ordinary
// gateway and egress interfaces. Both identities are pinned to the first observation.
// This is read-only: no forwarding, firewall, DNS, routing or service
// authority is acquired, and NAT policy and WAN reachability are not attested.
func NewIPv4GatewayPrerequisiteObserver(tunnel, egress string, address netip.Prefix) (func() error, error) {
	if !gatewayInterfaceName(tunnel) || !gatewayInterfaceName(egress) || tunnel == egress || tunnel == "lo" || egress == "lo" {
		return nil, errors.New("invalid gateway interfaces")
	}
	return newGatewayInterfaceSetObserver([]string{tunnel, egress}, observeLinuxInterface, func() error {
		if err := IPv4GatewayPreflight(tunnel, egress); err != nil {
			return err
		}
		interfaces, err := net.Interfaces()
		if err != nil {
			return errors.New("local interface inventory unavailable")
		}
		if err := inspectGatewayAddressesMode(tunnel, address, interfaces, func(i net.Interface) ([]net.Addr, error) {
			return i.Addrs()
		}, true); err != nil {
			return err
		}
		b, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + tunnel + "/forwarding")
		if err != nil || strings.TrimSpace(string(b)) != "1" {
			return errors.New("tunnel IPv4 forwarding prerequisite unavailable")
		}
		return nil
	})
}

// Pin the complete interface set for this read-only observer lifetime.
// A failed sample or identity mismatch remains terminal.
func newGatewayInterfaceSetObserver(names []string, observe func(string) (linuxInterfaceIdentity, error), sample func() error) (func() error, error) {
	if len(names) < 1 || len(names) > 2 || observe == nil || sample == nil {
		return nil, errLinuxInterfaceIdentity
	}
	names = append([]string(nil), names...)
	originals := make([]linuxInterfaceIdentity, 0, len(names))
	seenNames := map[string]bool{}
	seenIndices := map[int]bool{}
	for _, name := range names {
		if !gatewayInterfaceName(name) || name == "lo" || seenNames[name] {
			return nil, errLinuxInterfaceIdentity
		}
		identity, err := observe(name)
		if err != nil || identity.name != name || identity.index <= 0 || identity.namespaceInode == 0 || seenIndices[identity.index] {
			return nil, errLinuxInterfaceIdentity
		}
		if len(originals) > 0 && (identity.namespaceInode != originals[0].namespaceInode || identity.namespaceDevice != originals[0].namespaceDevice) {
			return nil, errLinuxInterfaceIdentity
		}
		seenNames[name] = true
		seenIndices[identity.index] = true
		originals = append(originals, identity)
	}
	var mu sync.Mutex
	var failed error
	same := func() bool {
		for i, name := range names {
			current, err := observe(name)
			if err != nil || current != originals[i] {
				return false
			}
		}
		return true
	}
	check := func() error {
		mu.Lock()
		defer mu.Unlock()
		if failed != nil {
			return failed
		}
		if !same() {
			failed = errLinuxInterfaceIdentity
			return failed
		}
		if err := sample(); err != nil {
			failed = err
			return failed
		}
		if !same() {
			failed = errLinuxInterfaceIdentity
		}
		return failed
	}
	if err := check(); err != nil {
		return nil, err
	}
	return check, nil
}

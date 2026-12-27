// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
)

var errLinuxSettingsOwnership = errors.New("native interface setting ownership unconfirmed")

type linuxOwnedSettings struct {
	mtu       int
	up        bool
	addresses map[netip.Prefix]bool
}

func readLinuxOwnedSettings(identity linuxInterfaceIdentity) (linuxOwnedSettings, error) {
	fail := func() (linuxOwnedSettings, error) { return linuxOwnedSettings{}, errLinuxSettingsOwnership }
	before, err := observeLinuxInterface(identity.name)
	if err != nil || before != identity {
		return fail()
	}
	iface, err := net.InterfaceByName(identity.name)
	if err != nil || iface == nil || iface.Index != identity.index || iface.MTU <= 0 {
		return fail()
	}
	raw, err := iface.Addrs()
	if err != nil {
		return fail()
	}
	s := linuxOwnedSettings{mtu: iface.MTU, up: iface.Flags&net.FlagUp != 0, addresses: map[netip.Prefix]bool{}}
	for _, addr := range raw {
		if addr == nil {
			return fail()
		}
		p, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return fail()
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return fail()
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if s.addresses[p] {
			return fail()
		}
		s.addresses[p] = true
	}
	after, err := observeLinuxInterface(identity.name)
	if err != nil || after != identity {
		return fail()
	}
	return s, nil
}

// Restrict the existing native operations to observed ownership. This guard
// never creates an additional operation. It only refuses stale compensation
// and verifies readback for mutations already requested by the executor.
// Observations are not atomic kernel leases and cannot detect identical
// replacement values or changes between observation and execution.
func guardLinuxOwnedSettings(iface string, baseline linuxOwnedSettings, read func() (linuxOwnedSettings, error), run LinuxIPRunner) LinuxIPRunner {
	var mu sync.Mutex
	addresses := map[netip.Prefix]bool{}
	var mtuReceipt int
	var upReceipt bool
	return func(args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		fail := func() (string, error) { return "", errLinuxSettingsOwnership }
		if read == nil || run == nil {
			return fail()
		}
		if len(args) == 5 && args[0] == "address" && (args[1] == "add" || args[1] == "del") && args[3] == "dev" && args[4] == iface {
			p, err := netip.ParsePrefix(args[2])
			if err != nil {
				return fail()
			}
			add := args[1] == "add"
			before, err := read()
			if err != nil {
				return fail()
			}
			if add {
				if baseline.addresses[p] || before.addresses[p] || addresses[p] {
					return fail()
				}
			} else {
				if !addresses[p] {
					return fail()
				}
				delete(addresses, p)
				if !before.addresses[p] && !before.up && p.Addr().Is6() {
					return "", nil // Linux drops IPv6 addresses when a link goes down
				}
				if !before.addresses[p] {
					return fail()
				}
			}
			out, err := run(args...)
			if err != nil {
				return out, err
			}
			after, err := read()
			if err != nil || after.addresses[p] != add {
				return fail()
			}
			if add {
				addresses[p] = true
			}
			return out, nil
		}
		if len(args) == 6 && args[0] == "link" && args[1] == "set" && args[2] == "dev" && args[3] == iface && args[4] == "mtu" {
			value, err := strconv.Atoi(args[5])
			if err != nil || value <= 0 {
				return fail()
			}
			before, err := read()
			if err != nil {
				return fail()
			}
			restore := value == baseline.mtu
			if restore {
				owned := mtuReceipt
				mtuReceipt = 0
				if owned == 0 || before.mtu != owned {
					return fail()
				}
			} else if mtuReceipt != 0 || before.mtu != baseline.mtu {
				return fail()
			}
			out, err := run(args...)
			if err != nil {
				return out, err
			}
			after, err := read()
			if err != nil || after.mtu != value {
				return fail()
			}
			if !restore {
				mtuReceipt = value
			}
			return out, nil
		}
		if len(args) == 5 && args[0] == "link" && args[1] == "set" && args[2] == "dev" && args[3] == iface && (args[4] == "up" || args[4] == "down") {
			up := args[4] == "up"
			before, err := read()
			if err != nil {
				return fail()
			}
			if up {
				if baseline.up || before.up || upReceipt {
					return fail()
				}
			} else {
				owned := upReceipt
				upReceipt = false
				if !owned || !before.up {
					return fail()
				}
			}
			out, err := run(args...)
			if err != nil {
				return out, err
			}
			after, err := read()
			if err != nil || after.up != up {
				return fail()
			}
			if up {
				upReceipt = true
			}
			return out, nil
		}
		// Any other link/address mutation is outside this narrow guard.
		if len(args) > 0 && (args[0] == "link" || args[0] == "address") {
			return fail()
		}
		return run(args...)
	}
}

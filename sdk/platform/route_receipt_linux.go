// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
)

var errLinuxRouteReceipt = errors.New("native route ownership readback unconfirmed")

// guardLinuxRouteCompensations adds conservative readback to the existing
// ordinary route executor. It records only routes added by this invocation.
// It never adopts an existing route, changes a route, or expands admission.
// Exact output equality narrows accidental deletion risk but is not a kernel
// lease: an equivalent replacement or concurrent privileged mutation cannot
// be ruled out by observations.
func guardLinuxRouteCompensations(iface string, run LinuxIPRunner) LinuxIPRunner {
	var mu sync.Mutex
	receipts := map[string]string{}
	return func(args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if run == nil {
			return "", errLinuxRouteReceipt
		}
		if len(args) < 3 || args[1] != "route" || (args[2] != "add" && args[2] != "del") {
			return run(args...)
		}
		if len(args) != 6 || (args[0] != "-4" && args[0] != "-6") || args[4] != "dev" || args[5] != iface {
			return "", errLinuxRouteReceipt
		}
		prefix, err := netip.ParsePrefix(args[3])
		if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() ||
			prefix.Addr().Is4In6() || prefix.Addr().Is4() != (args[0] == "-4") {
			return "", errLinuxRouteReceipt
		}
		key := args[0] + ":" + args[3]
		read := func() (string, error) {
			out, err := run(args[0], "route", "show", "exact", args[3])
			if err != nil {
				return "", errors.Join(errLinuxRouteReceipt, err)
			}
			return strings.TrimSpace(out), nil
		}
		if args[2] == "add" {
			if _, exists := receipts[key]; exists {
				return "", errLinuxRouteReceipt
			}
			before, err := read()
			if err != nil {
				return "", err
			}
			if before != "" {
				return "", errLinuxRouteReceipt
			}
			out, err := run(args...)
			if err != nil {
				return out, err
			}
			after, err := read()
			if err != nil {
				return out, err
			}
			if !linuxCreatedRouteReceiptMatches(after, prefix, iface) {
				return out, errLinuxRouteReceipt
			}
			receipts[key] = after
			return out, nil
		}
		receipt, exists := receipts[key]
		if !exists {
			return "", errLinuxRouteReceipt
		}
		// Retire the receipt before attempting compensation; a later call
		// cannot adopt or act on a replacement route.
		delete(receipts, key)
		current, err := read()
		if err != nil {
			return "", err
		}
		if current != receipt || !linuxCreatedRouteReceiptMatches(current, prefix, iface) {
			return "", errLinuxRouteReceipt
		}
		out, err := run(args...)
		if err != nil {
			return out, err
		}
		after, err := read()
		if err != nil {
			return out, err
		}
		if after != "" {
			return out, errLinuxRouteReceipt
		}
		return out, nil
	}
}

// A persistent TUN may be administratively up without a userspace reader.
// iproute2 can mark its direct route "linkdown". That flag is not connectivity
// evidence. It is permitted only for readback of a route just created by
// this invocation, never for accepting a pre-existing route. The exact
// original text, including the flag, remains mandatory during compensation.
func linuxCreatedRouteReceiptMatches(output string, prefix netip.Prefix, iface string) bool {
	if linuxExistingRouteMatches(output, prefix, iface) {
		return true
	}
	line := strings.TrimSpace(output)
	if strings.ContainsAny(line, "\r\n") || !strings.HasSuffix(line, " linkdown") {
		return false
	}
	return linuxExistingRouteMatches(strings.TrimSuffix(line, " linkdown"), prefix, iface)
}

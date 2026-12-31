// SPDX-License-Identifier: Apache-2.0

//go:build !android

package awgadapter

import (
	"os"
	"strings"
)

// The tunnel's own default route is in another table and does not show here.
func networkPresent() bool {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil || hasDefaultRoute(string(b)) {
		return true
	}
	b, err = os.ReadFile("/proc/net/ipv6_route")
	return err == nil && ipv6Gateway(string(b)) != ""
}

// hasDefaultRoute also counts one without a router, as mobile sticks have.
func hasDefaultRoute(table string) bool {
	for _, line := range strings.Split(table, "\n") {
		if f := strings.Fields(line); len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			return true
		}
	}
	return false
}

func canKeepBlocked() bool { return true }

func warmNativeShell() {}

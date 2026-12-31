// SPDX-License-Identifier: Apache-2.0

//go:build !android

package awgadapter

import (
	"os"
	"strings"
)

// hostHasIPv6 reports whether this system can give the tunnel an IPv6 address.
func hostHasIPv6(string) bool { return linuxHasIPv6(os.ReadFile) }

func linuxHasIPv6(read func(string) ([]byte, error)) bool {
	// New interfaces, the tunnel among them, start with the default setting.
	for _, scope := range []string{"all", "default"} {
		b, err := read("/proc/sys/net/ipv6/conf/" + scope + "/disable_ipv6")
		if err != nil || strings.TrimSpace(string(b)) != "0" {
			return false
		}
	}
	return true
}

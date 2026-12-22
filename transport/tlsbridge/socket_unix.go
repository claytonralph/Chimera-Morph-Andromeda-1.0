//go:build !windows

// SPDX-License-Identifier: Apache-2.0
package tlsbridge

import "syscall"

// Go's connected unicast UDP socket does not enable SO_REUSEADDR or
// SO_REUSEPORT. Keep that default; native OS ownership is not a host firewall.
func exclusiveUDPControl(network, address string, raw syscall.RawConn) error { return nil }

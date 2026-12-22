// SPDX-License-Identifier: Apache-2.0

//go:build windows

package chimeramorph

import (
	"errors"
	"syscall"
)

// WinRingBind may return raw Winsock errors, not *net.OpError.
// Windows WSA constants: ENETDOWN=10050, ENETUNREACH=10051,
// ENOBUFS=10055, ETIMEDOUT=10060, ECONNREFUSED=10061,
// EHOSTUNREACH=10065. These differ from pseudo-POSIX Windows errnos.
func isNetworkSendErrno(err error) bool {
	for _, code := range [...]syscall.Errno{10050, 10051, 10055, 10060, 10061, 10065} {
		if errors.Is(err, code) {
			return true
		}
	}
	return false
}

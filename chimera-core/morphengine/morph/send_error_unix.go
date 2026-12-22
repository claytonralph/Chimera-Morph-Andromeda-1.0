// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || aix || android || ios

package chimeramorph

import (
	"errors"
	"syscall"
)

// ENOBUFS may be local congestion rather than a bad route. Adaptive policy
// only trims optional Chimera padding; it does not claim to identify blocking.
func isNetworkSendErrno(err error) bool {
	return errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ETIMEDOUT)
}

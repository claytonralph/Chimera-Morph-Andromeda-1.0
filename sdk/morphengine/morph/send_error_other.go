// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly && !solaris && !aix && !android && !ios

package chimeramorph

// On unsupported systems, avoid inferring a network problem from a raw error.
func isNetworkSendErrno(err error) bool { return false }

// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"net"
	"os"
)

// IsNetworkSendFailure reports local socket errors that may indicate network
// unreachability or send-buffer pressure. It is not a censorship detector.
// Raw OS errors (notably from Windows WinRing) are supported, as well as
// errors wrapped in a net.OpError or fmt.Errorf. Reads are never send signals.
// Configuration/permission failures, closed sockets, EAGAIN and EINTR are
// deliberately excluded.
func IsNetworkSendFailure(err error) bool {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op != "write" {
		return false
	}
	if isNetworkSendErrno(err) {
		return true
	}
	// A deadline exceeded (wrapped or raw) is evidence of a local write
	// timeout. An arbitrary implementation of Temporary() is not enough.
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	return op != nil && op.Timeout()
}

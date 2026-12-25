// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import "syscall"

// Winsock SO_EXCLUSIVEADDRUSE is ~SO_REUSEADDR (-5). Set before bind;
// fail startup if the OS cannot enforce this socket option.
func exclusiveUDPControl(network, address string, raw syscall.RawConn) error {
	var sockErr error
	err := raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, ^syscall.SO_REUSEADDR, 1)
	})
	if err != nil {
		return err
	}
	return sockErr
}

// SPDX-License-Identifier: Apache-2.0

package deviceservice

import (
	"errors"
	"runtime"
	"syscall"
)

// isReset: a server that closes with something still unread resets.
func isReset(err error) bool {
	const windowsReset = syscall.Errno(10054)
	return errors.Is(err, syscall.ECONNRESET) || runtime.GOOS == "windows" && errors.Is(err, windowsReset)
}

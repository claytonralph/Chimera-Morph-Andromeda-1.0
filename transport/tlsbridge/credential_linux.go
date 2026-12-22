// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"os"
	"syscall"
)

func openCredential(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

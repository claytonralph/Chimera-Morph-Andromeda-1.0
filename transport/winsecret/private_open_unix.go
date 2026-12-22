// SPDX-License-Identifier: Apache-2.0

//go:build unix

// Original Chimera contribution.
package winsecret

import (
	"os"
	"syscall"
)

// A special file must not block startup before the opened-handle type check.
// Nonblocking open does not change ordinary regular-file reads.
func openPrivateInput(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

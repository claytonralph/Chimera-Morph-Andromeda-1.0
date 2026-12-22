// SPDX-License-Identifier: Apache-2.0

//go:build !unix

// Original Chimera contribution.
package winsecret

import "os"

func openPrivateInput(path string) (*os.File, error) {
	return os.Open(path)
}

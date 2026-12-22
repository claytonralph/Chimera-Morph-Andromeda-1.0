// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"chimera.dev/chimeraapp/offline/profileinput"
	"io"
)

func readBoundedLocalInput(input io.Reader, limit int) ([]byte, error) {
	return profileinput.ReadBoundedLocalInput(input, limit)
}

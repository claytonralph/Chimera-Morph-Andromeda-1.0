// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profileinput

import "chimera.dev/winsecret"

// MaxProfileBytes matches the existing application parser admission bound.
// This package owns only the private file snapshot, not backend parsing or
// permission to connect. The existing OS-specific file checks are retained.
const MaxProfileBytes = 1 << 20

func Read(path string) ([]byte, error) {
	return winsecret.ReadPrivateFile(path, MaxProfileBytes)
}

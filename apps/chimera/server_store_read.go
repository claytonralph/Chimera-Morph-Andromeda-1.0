// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import "chimera.dev/winsecret"

// readPrivateStoreFile checks the opened handle before reading: owner-only
// mode bits on Unix, the private-key ACL rules on Windows.
func readPrivateStoreFile(path string, limit int64) ([]byte, error) {
	return winsecret.ReadPrivateFile(path, limit)
}

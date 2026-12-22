//go:build !windows

// SPDX-License-Identifier: Apache-2.0
// Original Chimera contribution.
package main

// Without a per-user OS secret store the collection relies on the owner-only
// file mode that writeServerStore sets and readPrivateStoreFile enforces.
func protectServerStore(clear []byte) ([]byte, error) {
	return append([]byte(nil), clear...), nil
}

func unprotectServerStore(sealed []byte) ([]byte, error) {
	return append([]byte(nil), sealed...), nil
}

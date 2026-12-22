// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package directsetup

import (
	"errors"
	"os"
	"path/filepath"

	"chimera.dev/winsecret"
)

// ReadLocalIdentity consumes only a private, regular, single-link key file
// owned by the current user. The directory's parent remains a trust boundary.
// This does not establish permission to start a VPN session.
func ReadLocalIdentity(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("absolute clean identity path required")
	}
	before, err := os.Lstat(path)
	if err != nil || !privateProfileFile(before) {
		return "", errors.New("private identity unavailable")
	}
	raw, err := winsecret.ReadPrivateFile(path, 45)
	if err != nil {
		return "", errors.New("private identity unavailable")
	}
	defer clear(raw)
	after, err := os.Lstat(path)
	if err != nil || !privateProfileFile(after) || !os.SameFile(before, after) {
		return "", errors.New("identity file changed")
	}
	return decodeLocalIdentity(raw)
}

func validateLocalIdentityPath(string) error { return nil }

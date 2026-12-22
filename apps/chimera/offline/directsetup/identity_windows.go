// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package directsetup

import (
	"chimera.dev/platform/configstorefs"
	"errors"
	"path/filepath"
)

func ReadLocalIdentity(path string) (string, error) {
	if filepath.Ext(path) != ".key" {
		return "", errors.New("private identity requires a .key file")
	}
	raw, err := configstorefs.ReadEnrolmentFile(path, 45)
	if err != nil {
		return "", errors.New("private identity unavailable")
	}
	defer clear(raw)
	return decodeLocalIdentity(raw)
}

func validateLocalIdentityPath(path string) error {
	if filepath.Ext(path) != ".key" {
		return errors.New("private identity requires a .key file")
	}
	return nil
}

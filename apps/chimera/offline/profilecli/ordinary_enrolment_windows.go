// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profilecli

import (
	"chimera.dev/chimeraapp/offline/profileinput"
	"chimera.dev/platform/configstorefs"
	"errors"
	"path/filepath"
)

func ValidateEnrolledProfile(profile string) error { return ValidateWindowsOrdinary(profile, false) }
func ReadEnrolledProfile(path string) (string, error) {
	if filepath.Ext(path) != ".conf" {
		return "", errors.New("private profile requires a .conf file")
	}
	raw, err := configstorefs.ReadEnrolmentFile(path, profileinput.MaxProfileBytes)
	if err != nil {
		return "", errors.New("private profile unavailable")
	}
	defer clear(raw)
	return string(raw), nil
}

func ValidateEnrolledPath(path string) error {
	if filepath.Ext(path) != ".conf" {
		return errors.New("private profile requires a .conf file")
	}
	return nil
}

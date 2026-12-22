// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profilecli

import "chimera.dev/chimeraapp/offline/profileinput"

func ValidateEnrolledProfile(profile string) error { return ValidateLinuxForeground(profile) }
func ReadEnrolledProfile(path string) (string, error) {
	raw, err := profileinput.Read(path)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	return string(raw), nil
}

func ValidateEnrolledPath(string) error { return nil }

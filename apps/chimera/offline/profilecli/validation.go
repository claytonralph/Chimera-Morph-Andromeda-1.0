// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profilecli

import (
	profilecompat "chimera.dev/chimeraapp/offline/profileimport"
	"chimera.dev/configengine/ordinarypolicy"
	"errors"
)

func ValidateLinuxForeground(profile string) error {
	c, err := profilecompat.ValidateApplicationProfile(profile)
	if err != nil {
		return errors.New("ordinary foreground profile rejected")
	}
	return ordinarypolicy.ValidateForeground(PolicyProfile(c))
}
func ValidateWindowsOrdinary(profile string, allowPQ bool) error {
	c, err := profilecompat.ValidateOrdinaryApplicationProfile(profile)
	if err != nil {
		return errors.New("invalid ordinary VPN profile")
	}
	return ordinarypolicy.ValidatePrivateIPv4(PolicyProfile(c), allowPQ)
}

func ValidateWindowsInterface(name string) bool {
	if len(name) == 0 || len(name) > 15 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

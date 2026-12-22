// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package servercli

import (
	profilecompat "chimera.dev/chimeraapp/offline/profileimport"
	"chimera.dev/chimeraapp/offline/profileinput"
	coreprofile "chimera.dev/configengine/profile"
)

// LoadValidatedProfile shares the existing secure configuration reader
// and application validator across checking, read-only preflight and startup.
// Startup hands the exact validated snapshot to the existing session owner.
// This is an early rejection check, not authority to acquire native resources.
// The application manager still applies its own admission checks.
func LoadValidatedProfile(path string) (string, coreprofile.Config, error) {
	data, err := profileinput.Read(path)
	if err != nil {
		return "", coreprofile.Config{}, err
	}
	defer clear(data)
	profile := string(data)
	cfg, err := profilecompat.ValidateApplicationProfile(profile)
	if err != nil {
		return "", coreprofile.Config{}, err
	}
	return profile, cfg, nil
}
